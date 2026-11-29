use windows::core::{Error, HRESULT};
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_KEY_DELETED, ERROR_PATH_NOT_FOUND};
use windows_registry::{Type, CURRENT_USER};

use super::*;
use crate::test_support::reap_child::EchoChild;
use crate::test_support::registry_scratch::ScratchKey;

/// The value's name, written out so that renaming it in the code is a decision
/// a test notices: an installed release reads it by this name.
const VALUE: &str = "HoleDisabledByHole";

/// Where the scratch keys of these tests live under `Software\hole-tests`.
const AREA: &str = "disable-record";

/// The record in `scratch`, standing in for the service's key (HKLM is not writable here).
fn record_in(scratch: &ScratchKey) -> RecordKey {
    RecordKey::new(CURRENT_USER, scratch.path().to_owned())
}

#[skuld::test]
fn a_written_record_reads_present_and_a_cleared_one_absent() {
    let (scratch, key) = ScratchKey::created(AREA, "round-trip");
    let record = record_in(&scratch);
    assert_eq!(record.state(), RecordState::Absent);

    record.write().expect("write");
    assert_eq!(record.state(), RecordState::Present);
    assert_eq!(
        key.get_string(VALUE).expect("the value, by its name"),
        Stamp::current().encode(),
        "the writer's identity"
    );

    record.clear().expect("clear");
    assert_eq!(record.state(), RecordState::Absent);
    assert!(key.get_type(VALUE).is_err(), "the value is gone");
}

#[skuld::test]
fn a_record_names_its_writer_and_the_writer_is_running() {
    let (scratch, _key) = ScratchKey::created(AREA, "changer-running");
    let record = record_in(&scratch);
    assert_eq!(record.changer(), None, "no record, no changer");

    record.write().expect("write");
    assert_eq!(record.changer(), Some(Changer::Running), "this process wrote it");

    record.clear().expect("clear");
    assert_eq!(record.changer(), None);
}

#[skuld::test]
fn a_record_whose_writer_exited_names_no_running_changer() {
    let (scratch, key) = ScratchKey::created(AREA, "changer-exited");
    let mut writer = EchoChild::spawn();
    let stamp = Stamp::of_listed_process(writer.pid()).unwrap().expect("listed");
    key.set_string(VALUE, stamp.encode()).expect("the writer's record");
    assert_eq!(record_in(&scratch).changer(), Some(Changer::Running), "while it runs");

    writer.release_and_wait();
    assert_eq!(record_in(&scratch).changer(), Some(Changer::NotRunning));
    assert_eq!(
        record_in(&scratch).state(),
        RecordState::Present,
        "the record is still the fact"
    );
}

#[skuld::test]
fn a_record_whose_pid_now_names_another_process_names_no_running_changer() {
    let (scratch, key) = ScratchKey::created(AREA, "changer-reused");
    let here = Stamp::current();
    let reused = Stamp {
        pid: here.pid,
        created: here.created + 1,
    };
    key.set_string(VALUE, reused.encode())
        .expect("a record of a reused pid");
    assert_eq!(record_in(&scratch).changer(), Some(Changer::NotRunning));
}

/// A value that is not a stamp is a record (present) whose writer cannot be
/// shown to run, so it never holds a user in "in progress".
#[skuld::test]
fn a_value_that_is_not_a_stamp_is_present_with_no_running_changer() {
    for (ty, bytes) in [
        (Type::U32, 1u32.to_le_bytes().to_vec()),
        (Type::Bytes, vec![]),
        (Type::Other(11), vec![9]),
    ] {
        let (scratch, key) = ScratchKey::created(AREA, "not-a-stamp");
        key.set_bytes(VALUE, ty, &bytes).expect("a value of this type");
        assert_eq!(record_in(&scratch).state(), RecordState::Present, "{ty:?}");
        assert_eq!(record_in(&scratch).changer(), Some(Changer::NotRunning), "{ty:?}");
    }
    for text in ["", "garbage", "1", "1:2:3", "-1:5"] {
        let (scratch, key) = ScratchKey::created(AREA, "not-a-stamp-text");
        key.set_string(VALUE, text).expect("a string");
        assert_eq!(record_in(&scratch).changer(), Some(Changer::NotRunning), "{text:?}");
    }
}

#[skuld::test]
fn a_key_that_does_not_exist_reads_absent() {
    let scratch = ScratchKey::named(AREA, "no-key");
    assert_eq!(record_in(&scratch).state(), RecordState::Absent);
    assert!(!scratch.exists(), "reading made nothing");
}

#[skuld::test]
fn a_value_of_any_type_reads_present() {
    for (ty, bytes) in [
        (Type::U32, 7u32.to_le_bytes().to_vec()),
        (Type::U64, 7u64.to_le_bytes().to_vec()),
        (Type::String, vec![b'x', 0, 0, 0]),
        (Type::Bytes, vec![]),
        (Type::Bytes, vec![1, 2, 3]),
        (Type::Other(11), vec![9]),
    ] {
        let (scratch, key) = ScratchKey::created(AREA, "any-type");
        key.set_bytes(VALUE, ty, &bytes).expect("a value of this type");
        assert_eq!(record_in(&scratch).state(), RecordState::Present, "{ty:?} {bytes:?}");
    }
}

/// The key exists and cannot be opened for the read: the value may be there,
/// so the record counts as present, as an unreadable record does everywhere.
#[skuld::test]
fn a_key_that_cannot_be_read_reads_present() {
    let (scratch, key) = ScratchKey::created(AREA, "denied");
    key.set_u32(VALUE, 1).expect("the value");
    // Deny KEY_QUERY_VALUE to everyone, allow the rest (so cleanup works).
    scratch.set_dacl("D:P(D;;0x1;;;WD)(A;;KA;;;WD)");

    assert_eq!(record_in(&scratch).state(), RecordState::Present);
    assert_eq!(
        record_in(&scratch).changer(),
        Some(Changer::NotRunning),
        "cannot be shown to run"
    );
}

#[skuld::test]
fn only_a_not_found_answer_means_the_record_is_not_there() {
    let answer = |code: u32| missing(&Error::from_hresult(HRESULT::from_win32(code)));
    assert!(answer(ERROR_FILE_NOT_FOUND.0));
    // Anything else leaves the value's existence unknown.
    for code in [
        ERROR_ACCESS_DENIED.0,
        ERROR_PATH_NOT_FOUND.0,
        ERROR_KEY_DELETED.0,
        0x57,
        1450,
    ] {
        assert!(!answer(code), "{code}");
    }
}

#[skuld::test]
fn writing_is_idempotent_and_leaves_the_keys_other_values_alone() {
    let (scratch, key) = ScratchKey::created(AREA, "others");
    key.set_string("ImagePath", "C:\\hole.exe")
        .expect("a value of the service's");
    let record = record_in(&scratch);

    record.write().expect("write");
    record.write().expect("write again");
    assert_eq!(key.get_string("ImagePath").expect("untouched"), "C:\\hole.exe");

    record.clear().expect("clear");
    assert_eq!(key.get_string("ImagePath").expect("untouched"), "C:\\hole.exe");
    assert!(scratch.exists(), "clearing the record does not delete the key");
}

/// The record lives and dies with the key: there is no key to write into, and
/// writing does not make one (it would outlive the service).
#[skuld::test]
fn writing_without_a_key_fails_and_creates_nothing() {
    let scratch = ScratchKey::named(AREA, "write-no-key");
    let error = record_in(&scratch).write().expect_err("no key to write into");
    assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
    assert!(!scratch.exists());
}

#[skuld::test]
fn clearing_without_a_key_or_a_value_is_ok() {
    let scratch = ScratchKey::named(AREA, "clear-no-key");
    record_in(&scratch).clear().expect("no key: the record died with it");
    assert!(!scratch.exists());

    let (scratch, _key) = ScratchKey::created(AREA, "clear-no-value");
    record_in(&scratch).clear().expect("no value: nothing to clear");
}

/// A key that cannot be written to is an error to write and to clear: the
/// caller must know the record did not change.
#[skuld::test]
fn a_write_or_clear_the_key_refuses_is_an_error() {
    let (scratch, key) = ScratchKey::created(AREA, "write-denied");
    key.set_u32(VALUE, 1).expect("the value");
    // Deny KEY_SET_VALUE to everyone, allow the rest.
    scratch.set_dacl("D:P(D;;0x2;;;WD)(A;;KA;;;WD)");

    let record = record_in(&scratch);
    let write = record.write().expect_err("the key refuses the write");
    let clear = record.clear().expect_err("the key refuses the clear");
    assert_eq!(write.kind(), io::ErrorKind::PermissionDenied, "{write}");
    assert_eq!(clear.kind(), io::ErrorKind::PermissionDenied, "{clear}");
}

#[skuld::test]
fn the_service_record_is_a_value_under_the_services_own_key() {
    let record = RecordKey::service();
    assert_eq!(record.root.as_raw(), windows_registry::LOCAL_MACHINE.as_raw());
    assert_eq!(record.path, r"SYSTEM\CurrentControlSet\Services\HoleBridge");
}
