use std::sync::mpsc;

use super::*;

/// The log of the computer the test runs on, which was turned on at some time.
#[skuld::test]
fn the_log_names_the_start_of_the_computer() {
    let event = newest().unwrap().expect("the System log has a start of the computer");

    assert!(event.starts_the_computer());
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

/// Nothing starts the computer while a test runs, so this shows only that the system takes the subscription, which
/// tells nothing of the past.
#[skuld::test]
fn the_log_can_be_watched() {
    let (deliveries_tx, deliveries) = mpsc::channel();
    let on_delivery: OnDelivery = Box::new(move |delivery| deliveries_tx.send(delivery).unwrap());
    let on_delivery: &'static OnDelivery = Box::leak(Box::new(on_delivery));

    for _again in 0..2 {
        drop(SystemLog.subscribe(on_delivery).unwrap());
    }

    assert_eq!(deliveries.try_recv(), Err(mpsc::TryRecvError::Empty));
}
