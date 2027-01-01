//! The time asleep: Windows' interrupt time counts sleep and hibernation, its unbiased form does not.

use windows::Win32::System::WindowsProgramming::{QueryInterruptTime, QueryUnbiasedInterruptTime};

use crate::boot_session::TimeAsleep;

pub(super) fn time_asleep() -> TimeAsleep {
    loop {
        let before = unbiased();
        // SAFETY: the call takes nothing.
        let biased = unsafe { QueryInterruptTime() };
        // Both clocks move with each tick of the system's. Without one in between, they were read at one moment.
        if unbiased() == before {
            return TimeAsleep(biased - before);
        }
    }
}

fn unbiased() -> u64 {
    let mut time = 0;
    // SAFETY: `time` is writable.
    let read = unsafe { QueryUnbiasedInterruptTime(&mut time) };
    debug_assert!(read.as_bool(), "it fails only for a null pointer");
    time
}

#[cfg(test)]
#[path = "interrupt_time_tests.rs"]
mod interrupt_time_tests;
