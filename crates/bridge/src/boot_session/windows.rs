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
use tun_engine::routing::state::BootId;

use crate::disable_record::Stamp;

use super::{log_unrecorded, log_unrecorded_command, BootSession, StartupChoice, StartupDecision, SystemStartup};

mod boot_key;
mod boot_log;
mod interrupt_time;
mod log_watch;
mod memory;

use boot_key::{BootKey, Command, PowerOn, Record};
use interrupt_time::InterruptTime;
use log_watch::{Delivery, LastPowerOn, Reading};
use memory::SharedMemory;

/// The process id of the kernel's own process, `System`.
const SYSTEM_PID: u32 = 4;

/// This start of the kernel: when its own process was made. Fast Startup, hibernation and sleep keep that process, and
/// setting the clock does not change the time.
pub(crate) fn current_boot() -> io::Result<BootId> {
    let system = Stamp::of_listed_process(SYSTEM_PID)?;
    let system = system.ok_or_else(|| io::Error::other("the process list does not have the System process"))?;
    Ok(BootId::new(system.created().to_string()))
}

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
        if learned.command_placed {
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

    /// Notes a command given at `at`. `woke`: the computer's last wake, read after that.
    fn note_command_at(&self, at: InterruptTime, woke: io::Result<InterruptTime>) {
        let woke = woke
            .inspect_err(|error| {
                warn!(
                    error = error as &dyn std::error::Error,
                    "the system does not tell when the computer last woke, so this command may later be taken for one \
                     given after the next time it is turned on"
                );
            })
            .ok();
        if !self.known.memory.note_command(at, woke) {
            // The installer watches no log, so nothing receives this there.
            let _ = self.deliveries.send(Delivery::Command);
        }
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
                &boot_log::SystemLog::default(),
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
        // After `now`: if this is the wake of the last reading, the computer did not wake between that and the command.
        self.note_command_at(now, interrupt_time::last_wake());
    }

    fn record_command(&self) -> io::Result<()> {
        self.known.record_command()
    }

    /// The key goes with the kernel's session, and an install makes it.
    fn is_first_recovery(&self) -> bool {
        self.known.key.read() == Some(Record::default())
    }

    fn record_recovery(&self) -> io::Result<()> {
        self.known.key.write_recovered()
    }

    fn decide(&self) -> StartupDecision<'_> {
        let record = self.known.key.read();
        // The computer can be turned on again before the choice is carried out, so this goes with the decision.
        let memory = self.known.memory.get();
        let decision = decide(record.as_ref(), memory.reading.as_ref(), memory.command);
        let choice = decision.choice(memory.command.is_some());
        StartupDecision::new(choice, move |applied| {
            if !decision.handles(applied) {
                return;
            }
            let Some(reading) = memory.reading else {
                warn!(
                    "the Windows Event Log has not told which start of the computer this is, so it is not recorded that \
                     the startup choice was handled; a later start may apply it again"
                );
                return;
            };
            if let Err(error) = self.known.key.write_handled(reading.log.power_on.name()) {
                log_unrecorded(&error);
            }
        })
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

    /// Whether the power-on is handled once this is carried out. `applied`: whether the startup choice was applied.
    fn handles(self, applied: bool) -> bool {
        match self {
            Decision::Due => applied,
            Decision::CommandStands => true,
            Decision::CommandMayStand => false,
            Decision::Handled => false,
            Decision::Unknown => applied,
        }
    }
}

/// `record`: `None` if it cannot be read. `given`: the last command that this process was given.
fn decide(record: Option<&Record>, reading: Option<&Reading>, given: Option<Command>) -> Decision {
    let Some(reading) = reading else {
        return match (given, record) {
            (Some(_), _) => Decision::CommandMayStand,
            // The key is new, so the kernel is too, and nobody has done anything since.
            (
                None,
                Some(Record {
                    handled: None,
                    command: None,
                    recovered: _,
                }),
            ) => Decision::Due,
            (None, Some(_)) => Decision::Unknown,
            (None, None) => Decision::Unknown,
        };
    };
    let handled = match (record.and_then(|record| record.handled), reading.log.power_on.name()) {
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
    // The process's own is missing in the record if that could not be written.
    let commands = [record.and_then(|record| record.command), given];
    let command = commands.into_iter().flatten().max_by_key(|command| command.at);
    if command.is_some_and(|command| stands(command, reading)) {
        return Decision::CommandStands;
    }
    match record {
        Some(_) => Decision::Due,
        None => Decision::Unknown,
    }
}

/// Whether `command` came after the latest power-on. True as well if nothing tells: a person's command is not overridden by
/// a guess.
fn stands(command: Command, reading: &Reading) -> bool {
    // The last wake was that power-on or came after it. The one comparison of times, for a command with no log reading: both
    // are the kernel's own count, which nobody can set.
    if command.at > reading.last_wake {
        return true;
    }
    let sleeps = &reading.log.sleeps;
    let (power_on, shut_down) = match reading.log.power_on {
        // The log was cleared.
        LastPowerOn::NotInLog => return true,
        // The key and this process are of the kernel's session, and so is every command they have.
        LastPowerOn::NewKernel(_) => return true,
        LastPowerOn::FastStartup { event, shut_down } => (event, shut_down),
    };
    if command
        .log_end
        .is_some_and(|end| end == power_on || sleeps.contains(&end))
    {
        return true;
    }
    // Then the last wake was the power-on.
    if sleeps.is_empty() {
        return false;
    }
    match (command.log_end, shut_down) {
        // The log was not read in the wake of the command.
        (None, _) => true,
        // The log does not have how the computer was shut down, so an end that it does not have either can be that one.
        (Some(_), None) => true,
        // The log ends with the shutdown while it is late to tell of the power-on, or just before the computer goes off.
        (Some(end), Some(shut_down)) => end == shut_down,
    }
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;

#[cfg(test)]
#[path = "windows/order_tests.rs"]
mod order_tests;
