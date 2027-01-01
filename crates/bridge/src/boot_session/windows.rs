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

use boot_key::{BootKey, PowerOn, Record};
use log_watch::{LatestReading, Reading};

/// The installed service's power-ons.
pub struct ServiceBootSession {
    key: BootKey,
    latest: Arc<LatestReading>,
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
            latest: Arc::default(),
        }
    }
}

impl BootSession for ServiceBootSession {
    /// On a thread of its own, which nothing waits for: the process can end while the log does not answer.
    fn watch(&self, startups: UnboundedSender<SystemStartup>, ready: oneshot::Sender<()>) {
        let latest = Arc::clone(&self.latest);
        let watching = std::thread::Builder::new().name("boot-log".into()).spawn(move || {
            log_watch::follow(
                &boot_log::SystemLog,
                interrupt_time::last_wake,
                &latest,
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
        self.key.write_command(interrupt_time::now())
    }

    fn settle(&self, _commanded: bool, carry_out: &mut dyn FnMut(StartupChoice) -> bool) {
        let reading = self.latest.get();
        let decision = decide(self.key.read().as_ref(), reading.as_ref());
        let carried_out = carry_out(decision.choice());
        let handled = match decision {
            Decision::Due => carried_out,
            Decision::CommandStands => true,
            Decision::Handled => false,
            Decision::Unknown => carried_out,
        };
        // Without a reading the power-on has no name to record: it stays unhandled.
        if let (true, Some(reading)) = (handled, &reading) {
            if let Err(error) = self.key.write_handled(&reading.newest) {
                log_unrecorded(&error);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    Due,
    /// The power-on is not handled yet, and the person gave a command since.
    CommandStands,
    Handled,
    Unknown,
}

impl Decision {
    fn choice(self) -> StartupChoice {
        match self {
            Decision::Due => StartupChoice::Due,
            Decision::CommandStands => StartupChoice::NotDue,
            Decision::Handled => StartupChoice::NotDue,
            Decision::Unknown => StartupChoice::Unknown,
        }
    }
}

/// `record`: `None` if it cannot be read. `reading`: `None` if the log could not be.
fn decide(record: Option<&Record>, reading: Option<&Reading>) -> Decision {
    let Some(record) = record else {
        return Decision::Unknown;
    };
    let Some(reading) = reading else {
        return match record {
            // The key is new, so the kernel is too, and nobody has done anything since.
            Record {
                handled: None,
                command: None,
            } => Decision::Due,
            Record { .. } => Decision::Unknown,
        };
    };
    let handled = match (&record.handled, &reading.newest) {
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
    match record.command {
        // The last wake was not that power-on, so it does not tell whether the command came after it.
        Some(_) if reading.slept_since => Decision::CommandStands,
        Some(command) if command > reading.last_wake => Decision::CommandStands,
        Some(_) => Decision::Due,
        None => Decision::Due,
    }
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
