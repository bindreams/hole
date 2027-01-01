//! What this process has seen of the power-ons, and what it was told and did since. The registry and the log may not have
//! it: a write or a read of them can fail, and the log can be cleared.

use std::sync::{Mutex, MutexGuard, PoisonError};

use super::boot_key::{PowerOn, PowerOnEvent};
use super::interrupt_time::InterruptTime;
use super::log_watch::Reading;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Memory {
    /// The first one that told of the latest power-on. None while the log could not be read.
    pub(super) reading: Option<Reading>,
    /// The last power-on that the log delivered, until a reading takes it in.
    pub(super) delivered: Option<PowerOnEvent>,
    /// When the person last gave this process a command.
    pub(super) command: Option<InterruptTime>,
    /// When the startup choice was carried out without a reading, until the first reading is settled.
    pub(super) unread_choice: Option<InterruptTime>,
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

    /// [`Self::get`], for the decision about the power-on that it tells of.
    pub(super) fn for_decision(&self) -> Memory {
        let mut memory = self.lock();
        let decided_from = *memory;
        if memory.reading.is_some() {
            memory.unread_choice = None;
        }
        decided_from
    }

    pub(super) fn note_command(&self, at: InterruptTime) {
        self.lock().command = Some(at);
    }

    pub(super) fn note_unread_choice(&self, at: InterruptTime) {
        self.lock().unread_choice = Some(at);
    }

    /// The log delivered `event`. The next reading tells of it, also if the log has lost it by then.
    pub(super) fn deliver(&self, event: PowerOnEvent) {
        let mut memory = self.lock();
        // The log can be read before it delivers, so a reading may have told of this one, or of a later one.
        let known = memory
            .reading
            .is_some_and(|reading| reading.newest >= PowerOn::Event(event));
        if !known {
            memory.delivered = Some(event);
        }
    }

    /// Takes in `reading` if it tells of another power-on, and returns whether it does.
    pub(super) fn learn(&self, reading: Reading) -> bool {
        let mut memory = self.lock();
        memory.delivered = None;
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
