use std::sync::mpsc;

use super::*;

/// The log of the computer the test runs on, which was turned on at some time.
#[skuld::test]
fn the_log_names_the_start_of_the_computer() {
    let event = newest().unwrap().expect("the System log has a start of the computer");

    assert!(event.starts_the_computer());
    assert!(event.at() < SystemTime::now());
    assert_eq!(newest().unwrap().map(|again| again.id()), Some(event.id()));
}

/// As in a log that was cleared.
#[skuld::test]
fn a_log_without_a_start_of_the_computer_is_no_failure() {
    let none = w!("*[System[Provider[@Name='Microsoft-Windows-Kernel-Boot'] and (EventID=27) and (EventRecordID=0)]]");

    assert_eq!(newest_in(CHANNEL, none).unwrap(), None);
}

#[skuld::test]
fn a_log_that_cannot_be_read_is_a_failure() {
    newest_in(w!("No such log"), BOOT_EVENTS).unwrap_err();
}

#[skuld::test]
fn a_time_is_read_from_a_filetime() {
    let event = BootEvent {
        record: 1,
        created: UNIX_EPOCH_FILETIME + 15_000_000,
        boot_type: BootType::Full,
    };
    assert_eq!(event.at(), UNIX_EPOCH + Duration::from_millis(1500));
}

/// Nothing starts the computer while a test runs, so this shows only that the system takes the subscription, which
/// tells nothing of the past.
#[skuld::test]
fn the_log_can_be_watched() {
    let (events_tx, events) = mpsc::channel();

    watch(move |event| events_tx.send(event).unwrap()).unwrap();

    assert_eq!(events.try_recv(), Err(mpsc::TryRecvError::Empty));
}
