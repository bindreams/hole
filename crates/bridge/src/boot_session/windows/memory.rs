//! What this process has read of the latest power-on, and the last command it was given. The key may not have the command,
//! since a write of it can fail.

use std::sync::{Mutex, MutexGuard, PoisonError};

use super::boot_key::{Command, LogEvent, PowerOn};
use super::interrupt_time::InterruptTime;
use super::log_watch::Reading;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Memory {
    /// The first one that told of the latest power-on. None while the log could not be read.
    pub(super) reading: Option<Reading>,
    /// The last wake at the newest reading, and the log's last power-on or sleep as the computer came out of that wake:
    /// a sleep it goes to later is not it.
    log_end: Option<(InterruptTime, LogEvent)>,
    /// The last one that the person gave this process.
    pub(super) command: Option<Command>,
    /// The last wake before [`Self::command`]. None if the system did not tell.
    woke_before_command: Option<InterruptTime>,
}

/// What a reading told that the process did not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Learned {
    /// There was another power-on.
    pub(super) power_on: bool,
    /// Where the log ended when the last command was given.
    pub(super) command_placed: bool,
}

impl Memory {
    /// Notes where the log ended when the command was given, if that is known now and was not before.
    fn place_command(&mut self) -> bool {
        let (Some((read_at, end)), Some(command)) = (self.log_end, &mut self.command) else {
            return false;
        };
        // In one wake, the reading and the command can have come in either order.
        if self.woke_before_command != Some(read_at) || command.log_end == Some(end) {
            return false;
        }
        command.log_end = Some(end);
        true
    }
}

#[derive(Default)]
pub(super) struct SharedMemory(Mutex<Memory>);

impl SharedMemory {
    fn lock(&self) -> MutexGuard<'_, Memory> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn get(&self) -> Memory {
        self.lock().clone()
    }

    /// Notes a command given at `at`. `woke` is the computer's last wake, read after that. Returns whether the log
    /// was read in that wake; if not, [`Self::learn`] is to be given a reading.
    pub(super) fn note_command(&self, at: InterruptTime, woke: Option<InterruptTime>) -> bool {
        let mut memory = self.lock();
        memory.command = Some(Command { at, log_end: None });
        memory.woke_before_command = woke;
        memory.place_command()
    }

    /// Takes in what `reading` tells that is new.
    pub(super) fn learn(&self, reading: Reading) -> Learned {
        let mut memory = self.lock();
        let known = memory.reading.as_ref().map(|known| known.log.power_on.name());
        let power_on = match (known, reading.log.power_on.name()) {
            (None, _) => true,
            // The log was cleared, which tells nothing.
            (Some(PowerOn::Event(_)), PowerOn::NotInLog) => false,
            // The earlier reading tells more: the computer may have slept since.
            (Some(known), newest) => known != newest,
        };
        memory.log_end = match (memory.log_end, reading.log.power_on.name()) {
            // Only a power-on that the log was late to tell of is still before what happens in this wake.
            (Some((read_at, _)), PowerOn::Event(newest)) if read_at == reading.last_wake && power_on => {
                Some((read_at, newest))
            }
            (Some(end), _) if end.0 == reading.last_wake => Some(end),
            _ => reading.log.end().map(|end| (reading.last_wake, end)),
        };
        if power_on {
            memory.reading = Some(reading);
        }
        Learned {
            power_on,
            command_placed: memory.place_command(),
        }
    }
}

#[cfg(test)]
#[path = "memory_tests.rs"]
mod memory_tests;
