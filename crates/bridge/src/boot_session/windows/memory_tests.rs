use super::*;
use crate::boot_session::windows::boot_key::PowerOnEvent;

/// The process reads the log again after the computer slept. That says less than the first reading: which commands came
/// after the power-on.
#[skuld::test]
fn the_first_reading_of_a_power_on_is_kept() {
    let memory = SharedMemory::default();
    let first = Reading {
        newest: PowerOn::Event(PowerOnEvent { record: 1, created: 0 }),
        slept_since: false,
        last_wake: InterruptTime(7),
    };
    assert!(memory.learn(first).power_on);

    assert!(
        !memory
            .learn(Reading {
                slept_since: true,
                last_wake: InterruptTime(8),
                ..first
            })
            .power_on
    );

    assert_eq!(memory.get().reading, Some(first));
}

fn reading(record: u64, last_wake: u64) -> Reading {
    Reading {
        newest: PowerOn::Event(PowerOnEvent { record, created: 0 }),
        slept_since: false,
        last_wake: InterruptTime(last_wake),
    }
}

/// Which power-on the last command is known to have followed.
fn followed(memory: &SharedMemory) -> Option<u64> {
    memory.get().command.unwrap().followed.map(|power_on| power_on.record)
}

/// The computer woke last at the time `woke` says.
fn command(memory: &SharedMemory, at: u64, woke: Option<u64>) -> bool {
    memory.note_command(InterruptTime(at), woke.map(InterruptTime))
}

#[skuld::test]
fn a_command_followed_the_power_on_that_was_read_if_the_computer_has_not_woken_since() {
    let memory = SharedMemory::default();
    memory.learn(reading(1, 7));

    assert!(command(&memory, 8, Some(7)));
    assert_eq!(followed(&memory), Some(1));
    // That wake can be another power-on, which the log has not told of yet.
    for woke in [Some(9), None] {
        assert!(!command(&memory, 10, woke), "{woke:?}");
        assert_eq!(followed(&memory), None, "{woke:?}");
    }
}

/// The log is read after the command, and tells whether the last wake before it was a power-on.
#[skuld::test]
fn a_later_reading_tells_which_power_on_a_command_followed() {
    for (known, newest) in [(None, 1), (Some(1), 1), (Some(1), 2)] {
        let case = format!("{known:?}, then {newest}");
        let memory = SharedMemory::default();
        if let Some(known) = known {
            memory.learn(reading(known, 7));
        }
        assert!(!command(&memory, 10, Some(9)), "{case}");

        let learned = memory.learn(reading(newest, 9));

        assert!(learned.command_followed, "{case}");
        assert_eq!(followed(&memory), Some(newest), "{case}");
        assert!(!memory.learn(reading(newest, 9)).command_followed, "{case}: told twice");
        // The computer slept, and the process knows that nothing else happened.
        memory.learn(reading(newest, 11));
        assert!(command(&memory, 12, Some(11)), "{case}");
    }
}

/// The computer woke between the two, so a power-on can have been between them.
#[skuld::test]
fn a_reading_of_another_wake_does_not_tell_what_a_command_followed() {
    for woke_at_reading in [8, 11] {
        let memory = SharedMemory::default();
        command(&memory, 10, Some(9));

        assert!(!memory.learn(reading(1, woke_at_reading)).command_followed);

        assert_eq!(followed(&memory), None);
    }
}

/// The process started so early that the log still answered with the power-on before.
#[skuld::test]
fn a_log_that_tells_late_of_a_power_on_corrects_what_a_command_followed() {
    let memory = SharedMemory::default();
    memory.learn(reading(1, 7));
    command(&memory, 8, Some(7));

    assert!(memory.learn(reading(2, 7)).command_followed);

    assert_eq!(followed(&memory), Some(2));
}

/// A log that has no power-on is no witness of when there was one.
#[skuld::test]
fn an_empty_log_does_not_tell_what_a_command_followed() {
    let empty = Reading {
        newest: PowerOn::NotInLog,
        ..reading(0, 7)
    };
    let memory = SharedMemory::default();
    memory.learn(empty);
    assert!(!command(&memory, 8, Some(7)));

    memory.learn(reading(1, 5));
    memory.learn(empty);

    assert!(
        !command(&memory, 9, Some(7)),
        "the reading of the empty log was taken for one of the power-on"
    );
}
