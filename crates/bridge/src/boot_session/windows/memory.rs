//! What this process has read of the latest power-on, and when it was last given a command. The key may not have the
//! command, since a write of it can fail.

use std::sync::{Mutex, MutexGuard, PoisonError};

use super::boot_key::PowerOn;
use super::interrupt_time::InterruptTime;
use super::log_watch::Reading;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Memory {
    /// The first one that told of the latest power-on. None while the log could not be read.
    pub(super) reading: Option<Reading>,
    /// When the person last gave this process a command.
    pub(super) command: Option<InterruptTime>,
}

#[derive(Default)]
pub(super) struct SharedMemory(Mutex<Memory>);

impl SharedMemory {
    fn lock(&self) -> MutexGuard<'_, Memory> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn get(&self) -> Memory {
        *self.lock()
    }

    pub(super) fn note_command(&self, at: InterruptTime) {
        self.lock().command = Some(at);
    }

    /// Takes in `reading` if it tells of another power-on, and returns whether it does.
    pub(super) fn learn(&self, reading: Reading) -> bool {
        let mut memory = self.lock();
        let news = match memory.reading.map(|known| (known.newest, reading.newest)) {
            None => true,
            // The log was cleared.
            Some((PowerOn::Event(_), PowerOn::NotInLog)) => false,
            // The earlier reading tells more: the computer may have slept since.
            Some((known, newest)) => known != newest,
        };
        if news {
            memory.reading = Some(reading);
        }
        news
    }
}

#[cfg(test)]
#[path = "memory_tests.rs"]
mod memory_tests;
