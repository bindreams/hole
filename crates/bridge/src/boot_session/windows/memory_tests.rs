use super::*;
use crate::boot_session::windows::log_watch::{LastPowerOn, Newest};

fn event(record: u64) -> LogEvent {
    LogEvent { record, created: 0 }
}

/// Of a log that ends with the power-on `record`.
fn reading(record: u64, last_wake: u64) -> Reading {
    Reading {
        log: Newest {
            power_on: LastPowerOn::FastStartup {
                event: event(record),
                shut_down: Some(event(record - 1)),
            },
            sleeps: Vec::new(),
        },
        last_wake: InterruptTime(last_wake),
    }
}

/// Of a log that ends with the sleep `sleep`.
fn slept(record: u64, sleep: u64, last_wake: u64) -> Reading {
    let mut reading = reading(record, last_wake);
    reading.log.sleeps.push(event(sleep));
    reading
}

fn cleared(last_wake: u64) -> Reading {
    Reading {
        log: Newest {
            power_on: LastPowerOn::NotInLog,
            sleeps: Vec::new(),
        },
        last_wake: InterruptTime(last_wake),
    }
}

/// Where the log is known to have ended when the last command was given.
fn log_end(memory: &SharedMemory) -> Option<u64> {
    memory.get().command.unwrap().log_end.map(|event| event.record)
}

/// The computer woke last at the time `woke` says.
fn command(memory: &SharedMemory, at: u64, woke: Option<u64>) -> bool {
    memory.note_command(InterruptTime(at), woke.map(InterruptTime))
}

/// The process reads the log again after the computer slept. That says less than the first reading: which commands came
/// after the power-on.
#[skuld::test]
fn the_first_reading_of_a_power_on_is_kept() {
    let memory = SharedMemory::default();
    assert!(memory.learn(reading(1, 7)).power_on);

    for later in [slept(1, 3, 8), cleared(8)] {
        assert!(!memory.learn(later).power_on);
        assert_eq!(memory.get().reading, Some(reading(1, 7)));
    }
}

#[skuld::test]
fn a_command_goes_with_the_reading_of_its_wake() {
    let memory = SharedMemory::default();
    memory.learn(reading(1, 7));

    assert!(command(&memory, 8, Some(7)));
    assert_eq!(log_end(&memory), Some(1));
    // That wake can be another power-on, which the log has not told of yet.
    for woke in [Some(9), None] {
        assert!(!command(&memory, 10, woke), "{woke:?}");
        assert_eq!(log_end(&memory), None, "{woke:?}");
    }
}

/// The log is read after the command.
#[skuld::test]
fn a_command_goes_with_a_later_reading_of_its_wake() {
    for (known, later, end) in [
        (None, reading(1, 9), 1),
        (Some(reading(1, 7)), slept(1, 3, 9), 3),
        (Some(reading(1, 7)), reading(4, 9), 4),
        // The log told late of the power-on.
        (Some(slept(1, 3, 9)), reading(4, 9), 4),
    ] {
        let case = format!("{known:?}, then {later:?}");
        let memory = SharedMemory::default();
        if let Some(known) = known {
            memory.learn(known);
        }
        command(&memory, 10, Some(9));

        assert!(memory.learn(later.clone()).command_placed, "{case}");

        assert_eq!(log_end(&memory), Some(end), "{case}");
        assert!(!memory.learn(later).command_placed, "{case}: told twice");
    }
}

/// The computer woke between the two.
#[skuld::test]
fn a_command_does_not_go_with_a_reading_of_another_wake() {
    for woke_at_reading in [8, 11] {
        let memory = SharedMemory::default();
        command(&memory, 10, Some(9));

        assert!(!memory.learn(reading(1, woke_at_reading)).command_placed);

        assert_eq!(log_end(&memory), None);
    }
}

#[skuld::test]
fn an_empty_log_tells_nothing_of_where_a_command_was() {
    let memory = SharedMemory::default();
    memory.learn(cleared(7));
    assert!(!command(&memory, 8, Some(7)));

    memory.learn(reading(1, 7));
    memory.learn(cleared(7));

    assert!(
        command(&memory, 9, Some(7)),
        "what was read before it was emptied stays true"
    );
    assert_eq!(log_end(&memory), Some(1));
}

/// As the computer shuts down, the process can read the log once more.
#[skuld::test]
fn a_sleep_after_a_reading_is_not_where_a_command_was() {
    let memory = SharedMemory::default();
    memory.learn(reading(1, 7));
    command(&memory, 8, Some(7));

    assert!(!memory.learn(slept(1, 3, 7)).command_placed);

    assert_eq!(log_end(&memory), Some(1));
}
