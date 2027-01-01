//! A boot on Windows: the newest start of the computer in the Windows Event Log, compared with a registry key that does
//! not outlive the kernel's session.
//!
//! The key alone is not enough: "Shut down" with Fast Startup keeps the kernel's session, and with it the key and a
//! running service. The log's boot event tells that power-on.

use std::io;
use std::sync::Arc;

use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;
use tracing::warn;

use super::{BootSession, SystemStartup, ThisBoot, TimeAsleep};

mod boot_key;
mod boot_log;
mod interrupt_time;
mod log_watch;

use boot_key::{BootKey, BootName, Recorded};
use log_watch::{Answer, LatestBoot};

/// The installed service's boot record.
pub struct ServiceBootSession {
    key: BootKey,
    latest: Arc<LatestBoot>,
}

impl ServiceBootSession {
    /// The registry key of the service must exist by the time a boot is recorded.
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

    /// Asks the log once which boot this is, for a process that does not watch it. Waits for the answer.
    pub fn ask_once(&self) {
        let newest = boot_log::newest();
        if let Err(error) = &newest {
            warn!(
                error = error as &dyn std::error::Error,
                "cannot read the start of the computer in the Windows Event Log"
            );
        }
        self.latest.answered(newest.ok());
    }
}

impl BootSession for ServiceBootSession {
    /// On a thread of its own, which nothing waits for: the process can end while the log does not answer.
    fn watch(&self, startups: UnboundedSender<SystemStartup>, ready: oneshot::Sender<()>) {
        let latest = Arc::clone(&self.latest);
        let watching = std::thread::Builder::new().name("boot-log".into()).spawn(move || {
            log_watch::follow(
                &boot_log::SystemLog,
                &latest,
                interrupt_time::time_asleep,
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

    fn read(&self) -> ThisBoot {
        this_boot(&self.key.read(), &self.latest.answer())
    }

    /// The key is made also when the boot has no name to give, so that a later start is not taken for the first.
    fn record(&self) -> io::Result<()> {
        // A start of the computer that arrives meanwhile waits: the key never goes back to the boot before it.
        self.latest.with_answer(|answer| {
            let name = match answer {
                Answer::Pending => match self.key.read() {
                    Recorded::Absent => BootName::Unknown,
                    // It may name this boot. The start of the bridge waits for the answer, and then records it.
                    Recorded::Under(_) => return Ok(()),
                },
                Answer::Unreadable => BootName::Unknown,
                Answer::NoEvent => BootName::NoEvent,
                Answer::Boot { id, .. } => BootName::Event(id.clone()),
            };
            self.key.write(&name)
        })
    }

    fn time_asleep(&self) -> TimeAsleep {
        interrupt_time::time_asleep()
    }
}

/// Which start this is.
fn this_boot(key: &Recorded, latest: &Answer) -> ThisBoot {
    let name = match key {
        Recorded::Absent => return ThisBoot::FirstStart,
        Recorded::Under(name) => name,
    };
    match (name, latest) {
        (_, Answer::Pending) => ThisBoot::Unknown,
        (_, Answer::Unreadable) => ThisBoot::Unknown,
        (BootName::Event(recorded), Answer::Boot { id, .. }) if recorded == id => ThisBoot::Restart,
        (BootName::Event(_another), Answer::Boot { .. }) => ThisBoot::FirstStart,
        // The log was cleared since the record.
        (BootName::Event(_), Answer::NoEvent) => ThisBoot::Restart,
        (BootName::NoEvent, Answer::NoEvent) => ThisBoot::Restart,
        // It was written after the record.
        (BootName::NoEvent, Answer::Boot { .. }) => ThisBoot::FirstStart,
        // The event is from after this process started, and the record from before the event.
        (
            BootName::Unknown,
            Answer::Boot {
                lived_through: true, ..
            },
        ) => ThisBoot::FirstStart,
        (
            BootName::Unknown,
            Answer::Boot {
                lived_through: false, ..
            },
        ) => ThisBoot::Unknown,
        (BootName::Unknown, Answer::NoEvent) => ThisBoot::Unknown,
    }
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
