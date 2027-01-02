//! Windows' interrupt time: it counts from the start of the kernel, through sleep and hibernation, and setting the clock
//! does not change it.

use std::ffi::c_void;
use std::io;

use windows::Win32::System::Power::{CallNtPowerInformation, LastWakeTime};
use windows::Win32::System::WindowsProgramming::QueryInterruptTimePrecise;

/// In units of 100 ns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct InterruptTime(pub(super) u64);

pub(super) fn now() -> InterruptTime {
    // SAFETY: the call takes nothing.
    InterruptTime(unsafe { QueryInterruptTimePrecise() })
}

/// When the computer last woke: from sleep, from hibernation, or by a power-on with Fast Startup. Zero if it has not
/// since its kernel started.
pub(super) fn last_wake() -> io::Result<InterruptTime> {
    let mut woke = 0u64;
    // SAFETY: the level takes no input and writes one `u64`, for which `woke` has the room stated.
    unsafe {
        CallNtPowerInformation(
            LastWakeTime,
            None,
            0,
            Some(std::ptr::from_mut(&mut woke).cast::<c_void>()),
            size_of_val(&woke) as u32,
        )
    }
    .ok()
    .map_err(io::Error::other)?;
    Ok(InterruptTime(woke))
}

#[cfg(test)]
#[path = "interrupt_time_tests.rs"]
mod interrupt_time_tests;
