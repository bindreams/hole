use std::convert::Infallible;
use std::sync::mpsc;

use windows::Win32::System::EventLog::EvtSubscribeActionError;

use super::*;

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
        let mut entries = entries.into_iter();
        let Ok(newest) = newest_of(|| Ok::<_, Infallible>(entries.next()));
        let sleeps = sleeps.into_iter().map(event).collect();
        assert_eq!(newest, Newest { power_on, sleeps }, "{case}");
        assert_eq!(newest.end(), end.map(event), "{case}");
    }
}

/// The log of the computer the test runs on, which was turned on at some time.
#[skuld::test]
fn the_log_names_the_start_of_the_computer() {
    let newest = SystemLog.newest().unwrap();

    assert_ne!(
        newest.power_on,
        LastPowerOn::NotInLog,
        "the System log has no start of the computer"
    );
    assert_eq!(SystemLog.newest().unwrap(), newest);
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
            power_on: LastPowerOn::NotInLog,
            sleeps: Vec::new(),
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

/// Every Restart of the computer ends the log's service first, so a loss is no failure. A log that stays away is one,
/// and the next subscription says so.
#[skuld::test]
fn a_lost_subscription_is_logged_without_a_warning() {
    let log = garter::test_utils::WaitableWriter::new();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log.clone())
        .with_ansi(false)
        .finish();
    let _logged = garter::tracing_test::set_default_in_current_thread(subscriber);
    let (told_tx, told) = mpsc::channel();
    let on_delivery: OnDelivery = Box::new(move |delivery| told_tx.send(delivery).unwrap());

    // SAFETY: the context is what `subscribe` hands over, and outlives the call. No handle is read for an error.
    unsafe {
        delivered(
            EvtSubscribeActionError,
            std::ptr::from_ref(&on_delivery).cast(),
            EVT_HANDLE(1818),
        )
    };

    assert_eq!(told.try_recv(), Ok(Delivery::Lost));
    let logged = log.snapshot();
    assert!(logged.contains("1818") && !logged.contains("WARN"), "{logged}");
}
