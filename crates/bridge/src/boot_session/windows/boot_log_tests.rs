use std::convert::Infallible;
use std::sync::mpsc;

use windows::Win32::System::EventLog::EvtSubscribeActionError;

use super::*;
use crate::test_support::log_capture::logs_of;

fn event(record: u64) -> LogEvent {
    LogEvent {
        record,
        created: 134_000_000_000_000_000,
    }
}

fn boot(record: u64, boot_type: BootType) -> Entry {
    Entry::Boot(BootEvent {
        event: event(record),
        boot_type,
    })
}

fn sleep(record: u64) -> Entry {
    Entry::Sleep(event(record))
}

fn new_kernel(record: u64) -> LastPowerOn {
    LastPowerOn::NewKernel(event(record))
}

fn fast_startup(record: u64, shut_down: Option<u64>) -> LastPowerOn {
    LastPowerOn::FastStartup {
        event: event(record),
        shut_down: shut_down.map(event),
    }
}

/// Each log with its newest entry first, as the system writes them.
#[skuld::test]
fn what_the_log_says_of_the_latest_power_on() {
    use BootType::{FastStartup, Full, Hibernate, Other};
    #[rustfmt::skip]
    let table = [
        // the log; its power-on, its sleeps since, its end
        ("turned on", vec![boot(1, Full)], new_kernel(1), vec![], Some(1)),
        ("turned on with Fast Startup",
            vec![boot(5, FastStartup), sleep(4), boot(1, Full)], fast_startup(5, Some(4)), vec![], Some(5)),
        ("the same before its event", vec![sleep(4), boot(1, Full)], new_kernel(1), vec![4], Some(4)),
        ("turned on with Fast Startup, and slept twice",
            vec![sleep(8), sleep(7), boot(5, FastStartup), sleep(4), sleep(3), boot(1, Full)],
            fast_startup(5, Some(4)), vec![8, 7], Some(8)),
        ("woken from hibernation",
            vec![boot(7, Hibernate), sleep(6), boot(5, FastStartup), sleep(4)],
            fast_startup(5, Some(4)), vec![6], Some(6)),
        ("a type this version does not know", vec![boot(5, Other(7)), boot(1, Full)], new_kernel(1), vec![], Some(1)),
        ("a Fast Startup that failed",
            vec![boot(6, Full), boot(5, FastStartup), boot(1, Full)], new_kernel(6), vec![], Some(6)),
        ("a shutdown that is not in the log",
            vec![boot(5, FastStartup), boot(1, Full)], fast_startup(5, None), vec![], Some(5)),
        ("the log begins after the shutdown", vec![boot(5, FastStartup)], fast_startup(5, None), vec![], Some(5)),
        ("cleared", vec![], LastPowerOn::NotInLog, vec![], None),
        ("cleared, then hibernated",
            vec![boot(5, Hibernate), sleep(4)], LastPowerOn::NotInLog, vec![4], Some(4)),
    ];
    for (case, entries, power_on, sleeps, end) in table {
        let expected: Vec<_> = entries
            .iter()
            .filter_map(|entry| match entry {
                Entry::Boot(BootEvent {
                    event,
                    boot_type: Other(other),
                }) => Some((event.record, *other)),
                Entry::Boot(_) | Entry::Sleep(_) => None,
            })
            .collect();
        let mut unknown = Vec::new();
        let mut entries = entries.into_iter();
        let Ok(newest) = newest_of(
            || Ok::<_, Infallible>(entries.next()),
            |event, boot_type| unknown.push((event.record, boot_type)),
        );
        let sleeps = sleeps.into_iter().map(event).collect();
        assert_eq!(newest, Newest { power_on, sleeps }, "{case}");
        assert_eq!(newest.end(), end.map(event), "{case}");
        assert_eq!(unknown, expected, "{case}");
    }
}

/// The log of the computer the test runs on, which was turned on at some time.
#[skuld::test]
fn the_log_names_the_start_of_the_computer() {
    let newest = SystemLog::default().newest().unwrap();

    assert_ne!(
        newest.power_on,
        LastPowerOn::NotInLog,
        "the System log has no start of the computer"
    );
    assert_eq!(SystemLog::default().newest().unwrap(), newest);
}

/// Every event of the System log that `query` finds.
fn found_by(query: PCWSTR) -> Vec<Entry> {
    // SAFETY: both strings are static, and the handle is closed when dropped.
    let found = unsafe { Owned::new(EvtQuery(None, CHANNEL, query, EvtQueryChannelPath.0).unwrap()) };
    let mut entries = Vec::new();
    loop {
        let mut next = [0isize; 1];
        let mut returned = 0;
        // SAFETY: `next` and `returned` are writable and outlive the call.
        if unsafe { EvtNext(*found, &mut next, INFINITE, 0, &mut returned) }.is_err() {
            break;
        }
        // SAFETY: the call gave this handle, and nothing else owns it.
        let event = unsafe { Owned::new(EVT_HANDLE(next[0])) };
        entries.push(Entry::read(*event).unwrap());
    }
    entries
}

/// What the system answers for a sleep event, which has no boot type. Only a computer that never slept has none.
#[skuld::test]
fn every_boot_and_sleep_event_of_the_log_can_be_read() {
    let found = found_by(BOOT_AND_SLEEP_EVENTS);
    assert!(!found.is_empty(), "the System log has no start of the computer");
}

/// The filter of the subscription, which a start of the computer has to get through.
#[skuld::test]
fn the_watched_events_are_the_starts_of_the_computer() {
    let boots = |entries: Vec<Entry>| -> Vec<BootEvent> {
        let boot = |entry| match entry {
            Entry::Boot(boot) => Some(boot),
            Entry::Sleep(_) => None,
        };
        entries.into_iter().filter_map(boot).collect()
    };
    let watched = found_by(BOOT_EVENTS);
    let count = watched.len();

    let watched = boots(watched);

    assert!(count > 0, "the System log has no start of the computer");
    assert_eq!(watched.len(), count, "another event is watched");
    assert_eq!(watched, boots(found_by(BOOT_AND_SLEEP_EVENTS)));
}

/// Each reading of the log finds the event again.
#[skuld::test]
fn a_start_of_an_unknown_type_is_logged_once() {
    let log = SystemLog::default();

    let logs = logs_of(|| {
        log.log_unknown(event(5), 7);
        log.log_unknown(event(5), 7);
        log.log_unknown(event(6), 7);
    });

    assert_eq!(logs.matches("WARN").count(), 2, "{logs}");
    assert!(logs.contains("boot_type=7"), "{logs}");
}

/// As in a log that was cleared.
#[skuld::test]
fn a_log_without_a_start_of_the_computer_is_no_failure() {
    let none = w!("*[System[Provider[@Name='Microsoft-Windows-Kernel-Boot'] and (EventID=27) and (EventRecordID=0)]]");

    assert_eq!(
        newest_in(CHANNEL, none, |_, _| {}).unwrap(),
        Newest {
            power_on: LastPowerOn::NotInLog,
            sleeps: Vec::new(),
        }
    );
}

#[skuld::test]
fn a_log_that_cannot_be_read_is_a_failure() {
    newest_in(w!("No such log"), BOOT_AND_SLEEP_EVENTS, |_, _| {}).unwrap_err();
}

/// Nothing starts the computer while a test runs, so this shows only that the system takes the subscription, which
/// tells nothing of the past.
#[skuld::test]
fn the_log_can_be_watched() {
    let (deliveries_tx, deliveries) = mpsc::channel();
    let on_delivery: OnDelivery = Box::new(move |delivery| deliveries_tx.send(delivery).unwrap());
    let on_delivery: &'static OnDelivery = Box::leak(Box::new(on_delivery));

    for _again in 0..2 {
        drop(SystemLog::default().subscribe(on_delivery).unwrap());
    }

    assert_eq!(deliveries.try_recv(), Err(mpsc::TryRecvError::Empty));
}

/// What the system's call of the subscription's callback with `action` tells the watch.
fn told_by(action: EVT_SUBSCRIBE_NOTIFY_ACTION, event: EVT_HANDLE) -> Vec<Delivery> {
    let (told_tx, told) = mpsc::channel();
    let on_delivery: OnDelivery = Box::new(move |delivery| told_tx.send(delivery).unwrap());
    // SAFETY: the context is what `subscribe` hands over, and outlives the call, which reads nothing through the handle.
    unsafe { delivered(action, std::ptr::from_ref(&on_delivery).cast(), event) };
    told.try_iter().collect()
}

#[skuld::test]
fn a_boot_event_that_the_system_delivers_is_told() {
    assert_eq!(
        told_by(EvtSubscribeActionDeliver, EVT_HANDLE::default()),
        [Delivery::Event]
    );
}

/// Every Restart of the computer ends the log's service first, so a loss is no failure. A log that stays away is one,
/// and the next subscription says so.
#[skuld::test]
fn a_lost_subscription_is_logged_without_a_warning() {
    let logged = logs_of(|| {
        assert_eq!(told_by(EvtSubscribeActionError, EVT_HANDLE(1818)), [Delivery::Lost]);
    });

    assert!(logged.contains("1818") && !logged.contains("WARN"), "{logged}");
}
