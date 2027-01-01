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
    assert!(memory.learn(first));

    assert!(!memory.learn(Reading {
        slept_since: true,
        last_wake: InterruptTime(8),
        ..first
    }));

    assert_eq!(memory.get().reading, Some(first));
}
