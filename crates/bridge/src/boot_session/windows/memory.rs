//! What this process has read of the latest power-on, and the last command it was given. The key may not have the command,
//! since a write of it can fail.

use std::sync::{Mutex, MutexGuard, PoisonError};

use super::boot_key::{Command, PowerOn};
use super::interrupt_time::InterruptTime;
use super::log_watch::Reading;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Memory {
    /// The first one that told of the latest power-on. None while the log could not be read.
    pub(super) reading: Option<Reading>,
    /// The last wake at the newest reading that told of that power-on. While it is the last one, no other power-on came.
    confirmed_at: Option<InterruptTime>,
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
    /// Which power-on the last command followed.
    pub(super) command_followed: bool,
}

impl Memory {
    /// Notes which power-on the command followed, if that is known now and was not before.
    fn place_command(&mut self) -> bool {
        let (Some(reading), Some(command)) = (self.reading, &mut self.command) else {
            return false;
        };
        let PowerOn::Event(newest) = reading.newest else {
            return false;
        };
        // Then the computer was not turned on between the reading and the command, in whichever order they came.
        let of_one_wake = self.woke_before_command.is_some() && self.woke_before_command == self.confirmed_at;
        if !of_one_wake || command.followed == Some(newest) {
            return false;
        }
        command.followed = Some(newest);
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
        *self.lock()
    }

    /// Notes a command given at `at`. `woke` is the computer's last wake, read after that. Returns whether it is known
    /// which power-on the command followed; if not, [`Self::learn`] finds out.
    pub(super) fn note_command(&self, at: InterruptTime, woke: Option<InterruptTime>) -> bool {
        let mut memory = self.lock();
        memory.command = Some(Command { at, followed: None });
        memory.woke_before_command = woke;
        memory.place_command()
    }

    /// Takes in what `reading` tells that is new.
    pub(super) fn learn(&self, reading: Reading) -> Learned {
        let mut memory = self.lock();
        let power_on = match memory.reading.map(|known| (known.newest, reading.newest)) {
            None => true,
            // The log was cleared, which tells nothing.
            Some((PowerOn::Event(_), PowerOn::NotInLog)) => {
                return Learned {
                    power_on: false,
                    command_followed: false,
                }
            }
            // The earlier reading tells more: the computer may have slept since.
            Some((known, newest)) => known != newest,
        };
        if power_on {
            memory.reading = Some(reading);
        }
        memory.confirmed_at = Some(reading.last_wake);
        Learned {
            power_on,
            command_followed: memory.place_command(),
        }
    }
}

#[cfg(test)]
#[path = "memory_tests.rs"]
mod memory_tests;
