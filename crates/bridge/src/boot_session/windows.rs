//! The power-ons on Windows: the newest one in the Windows Event Log, compared with a registry key that does not outlive
//! the kernel's session.
//!
//! The key alone is not enough: "Shut down" with Fast Startup keeps the kernel's session, and with it the key and a
//! running service. The log's boot event tells that power-on.

use std::io;
use std::sync::{mpsc, Arc, Mutex, PoisonError};

use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;
use tracing::warn;

use super::{log_unrecorded, log_unrecorded_command, BootSession, StartupChoice, SystemStartup};

mod boot_key;
mod boot_log;
mod interrupt_time;
mod log_watch;
mod memory;

use boot_key::{BootKey, Command, PowerOn, Record};
use log_watch::{Delivery, Reading};
use memory::SharedMemory;

/// The installed service's power-ons.
pub struct ServiceBootSession {
    known: Arc<Known>,
    /// Has the log read.
    deliveries: mpsc::Sender<Delivery>,
    /// Until [`BootSession::watch`] takes it.
    inbox: Mutex<Option<mpsc::Receiver<Delivery>>>,
}

/// What the service knows, in the key and in this process.
struct Known {
    key: BootKey,
    memory: SharedMemory,
    /// Held while a command is written, so that the key ends with the last one. Nothing but such a write waits for it.
    writing: Mutex<()>,
}

impl Known {
    fn record_command(&self) -> io::Result<()> {
        let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        match self.memory.get().command {
            Some(command) => self.key.write_command(command),
            None => Ok(()),
        }
    }

    /// Takes in `reading`, and returns whether it tells of another power-on.
    fn learn(&self, reading: Reading) -> bool {
        let learned = self.memory.learn(reading);
        if learned.command_followed {
            if let Err(error) = self.record_command() {
                log_unrecorded_command(&error);
            }
        }
        learned.power_on
    }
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
        let (deliveries, inbox) = mpsc::channel();
        Self {
            known: Arc::new(Known {
                key,
                memory: SharedMemory::default(),
                writing: Mutex::default(),
            }),
            deliveries,
            inbox: Mutex::new(Some(inbox)),
        }
    }
}

impl BootSession for ServiceBootSession {
    /// On a thread of its own, which nothing waits for: the process can end while the log does not answer.
    fn watch(&self, startups: UnboundedSender<SystemStartup>, ready: oneshot::Sender<()>) {
        let known = Arc::clone(&self.known);
        let inbox = self.inbox.lock().unwrap_or_else(PoisonError::into_inner).take();
        let deliveries = (self.deliveries.clone(), inbox.expect("the log is watched once"));
        let watching = std::thread::Builder::new().name("boot-log".into()).spawn(move || {
            log_watch::follow(
                &boot_log::SystemLog,
                interrupt_time::last_wake,
                |reading| known.learn(reading),
                deliveries,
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

    fn awaits_the_system(&self) -> bool {
        self.known.memory.get().reading.is_none()
    }

    fn note_command(&self) {
        let now = interrupt_time::now();
        // After `now`: if this is the wake of the last reading, no power-on came between that and the command.
        let woke = interrupt_time::last_wake().ok();
        if !self.known.memory.note_command(now, woke) {
            // In the installer nobody watches the log, and nobody will know.
            let _ = self.deliveries.send(Delivery::Command);
        }
    }

    fn record_command(&self) -> io::Result<()> {
        self.known.record_command()
    }

    fn settle(&self, carry_out: &mut dyn FnMut(StartupChoice) -> bool) {
        let record = self.known.key.read();
        // Before the choice is carried out: the computer can be turned on again meanwhile.
        let memory = self.known.memory.get();
        let decision = decide(record.as_ref(), memory.reading, memory.command);
        let carried_out = carry_out(decision.choice(memory.command.is_some()));
        let handled = match decision {
            Decision::Due => carried_out,
            Decision::CommandStands => true,
            Decision::CommandMayStand => false,
            Decision::Handled => false,
            Decision::Unknown => carried_out,
        };
        if !handled {
            return;
        }
        // Without a reading the power-on has no name to record.
        let Some(reading) = memory.reading else {
            return;
        };
        if let Err(error) = self.known.key.write_handled(reading.newest) {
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
            Decision::Handled => not_due,
            Decision::Unknown => StartupChoice::Unknown,
        }
    }
}

/// `record`: `None` if it cannot be read. `given`: the last command that this process was given.
fn decide(record: Option<&Record>, reading: Option<Reading>, given: Option<Command>) -> Decision {
    let Some(reading) = reading else {
        return match (given, record) {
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
    let stands = |command: Command| match (reading.slept_since, command.followed, reading.newest) {
        // The last wake was that power-on, or came after it.
        _ if command.at > reading.last_wake => true,
        (false, _, _) => false,
        // The computer slept since, so the time does not tell.
        (true, Some(followed), PowerOn::Event(newest)) => followed == newest,
        (true, None, _) => true,
        // The log was cleared.
        (true, Some(_), PowerOn::NotInLog) => true,
    };
    // The process's own is missing in the record if that could not be written.
    let commands = [record.and_then(|record| record.command), given];
    let command = commands.into_iter().flatten().max_by_key(|command| command.at);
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
