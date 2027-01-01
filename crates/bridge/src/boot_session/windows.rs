//! The power-ons on Windows: the newest one in the Windows Event Log, compared with a registry key that does not outlive
//! the kernel's session.
//!
//! The key alone is not enough: "Shut down" with Fast Startup keeps the kernel's session, and with it the key and a
//! running service. The log's boot event tells that power-on.

use std::io;
use std::sync::Arc;

use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;
use tracing::warn;

use super::{log_unrecorded, BootSession, StartupChoice, SystemStartup};

mod boot_key;
mod boot_log;
mod interrupt_time;
mod log_watch;
mod memory;

use boot_key::{BootKey, PowerOn, Record};
use memory::{Memory, SharedMemory};

/// The installed service's power-ons.
pub struct ServiceBootSession {
    key: BootKey,
    memory: Arc<SharedMemory>,
}

impl ServiceBootSession {
    /// The registry key of the service must exist by the time something is recorded.
    pub fn installed() -> Self {
        Self::at(BootKey::service())
    }

    /// Of a service whose key is `path` in the local machine's registry.
    pub fn of_service_key(path: &str) -> Self {
        Self::at(BootKey::under(|| windows_registry::LOCAL_MACHINE, path))
    }

    fn at(key: BootKey) -> Self {
        Self {
            key,
            memory: Arc::default(),
        }
    }
}

impl BootSession for ServiceBootSession {
    /// On a thread of its own, which nothing waits for: the process can end while the log does not answer.
    fn watch(&self, startups: UnboundedSender<SystemStartup>, ready: oneshot::Sender<()>) {
        let memory = Arc::clone(&self.memory);
        let watching = std::thread::Builder::new().name("boot-log".into()).spawn(move || {
            log_watch::follow(
                &boot_log::SystemLog,
                interrupt_time::last_wake,
                &memory,
                startups,
                ready,
                || std::thread::sleep(log_watch::RETRY_AFTER),
            );
        });
        if let Err(error) = watching {
            warn!(
                error = &error as &dyn std::error::Error,
                "cannot watch the Windows Event Log: a start of the computer that keeps this process goes unnoticed"
            );
        }
    }

    /// Only the time: which power-on the command followed is for [`Self::settle`] to find out.
    fn note_command(&self) -> io::Result<()> {
        let now = interrupt_time::now();
        // Before the key: `settle` reads the two the other way round, and never finds only the key's.
        self.memory.note_command(now);
        self.key.write_command(now)
    }

    fn settle(&self, carry_out: &mut dyn FnMut(StartupChoice) -> bool) {
        let record = self.key.read();
        let memory = self.memory.for_decision();
        // Before the choice is carried out: the computer can be turned on again meanwhile.
        let now = interrupt_time::now();
        let decision = decide(record.as_ref(), &memory);
        let carried_out = carry_out(decision.choice(memory.command.is_some()));
        let handled = match decision {
            Decision::Due => carried_out,
            Decision::CommandStands => true,
            Decision::CommandMayStand => false,
            Decision::CarriedOutUnread => true,
            Decision::Handled => false,
            Decision::Unknown => carried_out,
        };
        if !handled {
            return;
        }
        let Some(reading) = memory.reading else {
            // The power-on has no name to record.
            self.memory.note_unread_choice(now);
            return;
        };
        if let Err(error) = self.key.write_handled(reading.newest) {
            log_unrecorded(&error);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    Due,
    /// The power-on is not handled yet, and the person gave a command since.
    CommandStands,
    /// The person gave this process a command, and the log does not tell whether the computer was turned on since.
    CommandMayStand,
    /// This process carried out the choice while the log could not be read, so the power-on is not recorded yet.
    CarriedOutUnread,
    Handled,
    Unknown,
}

impl Decision {
    /// `commanded`: whether the person gave this process a command.
    fn choice(self, commanded: bool) -> StartupChoice {
        let not_due = match commanded {
            true => StartupChoice::Commanded,
            false => StartupChoice::NotDue,
        };
        match self {
            Decision::Due => StartupChoice::Due,
            Decision::CommandStands => not_due,
            Decision::CommandMayStand => not_due,
            Decision::CarriedOutUnread => not_due,
            Decision::Handled => not_due,
            Decision::Unknown => StartupChoice::Unknown,
        }
    }
}

/// `record`: `None` if it cannot be read.
fn decide(record: Option<&Record>, memory: &Memory) -> Decision {
    let Some(reading) = memory.reading else {
        return match (memory.command, record) {
            (Some(_), _) => Decision::CommandMayStand,
            // The key is new, so the kernel is too, and nobody has done anything since.
            (
                None,
                Some(Record {
                    handled: None,
                    command: None,
                }),
            ) => Decision::Due,
            (None, Some(_)) => Decision::Unknown,
            (None, None) => Decision::Unknown,
        };
    };
    let handled = match (record.and_then(|record| record.handled), reading.newest) {
        (None, _) => false,
        (Some(PowerOn::Event(handled)), PowerOn::Event(newest)) => handled == newest,
        // It was written after the record.
        (Some(PowerOn::NotInLog), PowerOn::Event(_)) => false,
        // The log was cleared, before the record or since.
        (Some(_), PowerOn::NotInLog) => true,
    };
    if handled {
        return Decision::Handled;
    }
    // If the computer slept since, the last wake was not that power-on, and does not tell what came after it.
    let stands = |at| reading.slept_since || at > reading.last_wake;
    if memory.unread_choice.is_some_and(stands) {
        return Decision::CarriedOutUnread;
    }
    // The process's own is missing in the record if that could not be written.
    let command = record.and_then(|record| record.command).max(memory.command);
    if command.is_some_and(stands) {
        return Decision::CommandStands;
    }
    match record {
        Some(_) => Decision::Due,
        None => Decision::Unknown,
    }
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
