use std::convert::Infallible;
use std::sync::mpsc;

use super::*;

fn boot(record: u64, boot_type: BootType) -> Entry {
    Entry::Boot(BootEvent {
        record,
        created: 134_000_000_000_000_000,
        boot_type,
    })
}

fn power_on(record: u64) -> PowerOn {
    PowerOn::Event(PowerOnEvent {
        record,
        created: 134_000_000_000_000_000,
    })
}

/// Each log with its newest entry first, as the system wrote them in the VM.
#[skuld::test]
fn what_the_log_says_of_the_latest_power_on() {
    use BootType::{FastStartup, Full, Hibernate, Other};
    use Entry::Sleep;
    let table = [
        ("turned on", vec![boot(1, Full)], power_on(1), None),
        (
            "turned on with Fast Startup",
            vec![boot(5, FastStartup), Sleep(4), boot(1, Full)],
            power_on(5),
            None,
        ),
        (
            "the same before its event",
            vec![Sleep(4), boot(1, Full)],
            power_on(1),
            Some(4),
        ),
        (
            "woken from hibernation",
            vec![boot(5, Hibernate), Sleep(4), boot(1, FastStartup)],
            power_on(1),
            Some(4),
        ),
        (
            "woken twice",
            vec![
                boot(9, Hibernate),
                Sleep(8),
                boot(5, Hibernate),
                Sleep(4),
                boot(1, Full),
            ],
            power_on(1),
            Some(8),
        ),
        (
            "a type this version does not know",
            vec![boot(5, Other(7)), boot(1, Full)],
            power_on(1),
            None,
        ),
        ("cleared", vec![], PowerOn::NotInLog, None),
        (
            "cleared, then hibernated",
            vec![boot(5, Hibernate), Sleep(4)],
            PowerOn::NotInLog,
            Some(4),
        ),
    ];
    for (case, entries, power_on, last_sleep) in table {
        let mut entries = entries.into_iter();
        let Ok(newest) = newest_of(|| Ok::<_, Infallible>(entries.next()));
        assert_eq!(newest, Newest { power_on, last_sleep }, "{case}");
    }
}

/// The log of the computer the test runs on, which was turned on at some time.
#[skuld::test]
fn the_log_names_the_start_of_the_computer() {
    let newest = SystemLog.newest().unwrap();

    assert_ne!(
        newest.power_on,
        PowerOn::NotInLog,
        "the System log has no start of the computer"
    );
    assert_eq!(SystemLog.newest().unwrap(), newest);
}

/// The system's callback, given this computer's events as the system gives them.
#[skuld::test]
fn a_delivery_names_the_power_on() {
    let (deliveries_tx, deliveries) = mpsc::channel();
    let on_delivery: OnDelivery = Box::new(move |delivery| deliveries_tx.send(delivery).unwrap());
    // SAFETY: both strings are static, and the handle is closed when dropped.
    let found = unsafe { Owned::new(EvtQuery(None, CHANNEL, BOOT_EVENTS, EvtQueryChannelPath.0).unwrap()) };
    loop {
        let mut next = [0isize; 1];
        let mut returned = 0;
        // SAFETY: `next` and `returned` are writable and outlive the call.
        if unsafe { EvtNext(*found, &mut next, INFINITE, 0, &mut returned) }.is_err() {
            break;
        }
        // SAFETY: the call gave this handle, and nothing else owns it.
        let event = unsafe { Owned::new(EVT_HANDLE(next[0])) };
        // SAFETY: the context is what `subscribe` gives, and it and the event outlive the call.
        unsafe {
            delivered(
                EvtSubscribeActionDeliver,
                std::ptr::from_ref(&on_delivery).cast(),
                *event,
            )
        };
    }

    let last = deliveries.try_iter().filter_map(|delivery| match delivery {
        Delivery::PowerOn(event) => Some(PowerOn::Event(event)),
        Delivery::Resumed => None,
        Delivery::Lost => panic!("an event could not be read"),
    });
    assert_eq!(last.last(), Some(SystemLog.newest().unwrap().power_on));
}

/// What the system answers for a sleep event, which has no boot type. Only a computer that never slept has none.
#[skuld::test]
fn every_boot_and_sleep_event_of_the_log_can_be_read() {
    // SAFETY: both strings are static, and the handle is closed when dropped.
    let found = unsafe { Owned::new(EvtQuery(None, CHANNEL, BOOT_AND_SLEEP_EVENTS, EvtQueryChannelPath.0).unwrap()) };
    let mut read = 0;
    loop {
        let mut next = [0isize; 1];
        let mut returned = 0;
        // SAFETY: `next` and `returned` are writable and outlive the call.
        if unsafe { EvtNext(*found, &mut next, INFINITE, 0, &mut returned) }.is_err() {
            break;
        }
        // SAFETY: the call gave this handle, and nothing else owns it.
        let event = unsafe { Owned::new(EVT_HANDLE(next[0])) };
        Entry::read(*event).unwrap();
        read += 1;
    }
    assert!(read > 0, "the System log has no start of the computer");
}

/// As in a log that was cleared.
#[skuld::test]
fn a_log_without_a_start_of_the_computer_is_no_failure() {
    let none = w!("*[System[Provider[@Name='Microsoft-Windows-Kernel-Boot'] and (EventID=27) and (EventRecordID=0)]]");

    assert_eq!(
        newest_in(CHANNEL, none).unwrap(),
        Newest {
            power_on: PowerOn::NotInLog,
            last_sleep: None
        }
    );
}

#[skuld::test]
fn a_log_that_cannot_be_read_is_a_failure() {
    newest_in(w!("No such log"), BOOT_AND_SLEEP_EVENTS).unwrap_err();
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
