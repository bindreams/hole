//! A boot on Windows: the newest start of the computer in the Windows Event Log, compared with a registry key that does
//! not outlive the kernel's session.
//!
//! The key alone is not enough: "Shut down" with Fast Startup keeps the kernel's session, and with it the key and a
//! running service. The log's boot event tells that power-on.

use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::mpsc::UnboundedSender;
use tracing::warn;

use super::{BootId, BootSession, SystemStartup, ThisBoot};

mod boot_key;
mod boot_log;

use boot_key::{BootKey, Recorded};
use boot_log::BootEvent;

/// The installed service's boot record.
pub struct ServiceBootSession {
    key: BootKey,
    /// The latest start of the computer that was sent. Newer than what the log answered before it.
    arrived: Arc<Mutex<Option<BootId>>>,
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
            arrived: Arc::default(),
        }
    }

    fn arrived(&self) -> Option<BootId> {
        self.arrived.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// What is done with each boot event that comes while this process runs.
    fn on_event(&self, startups: UnboundedSender<SystemStartup>) -> impl Fn(BootEvent) + Send + Sync + 'static {
        let arrived = Arc::clone(&self.arrived);
        move |event| {
            if !event.starts_the_computer() {
                return;
            }
            *arrived.lock().unwrap_or_else(PoisonError::into_inner) = Some(event.id());
            // Nobody receives once the bridge ends.
            let _ = startups.send(SystemStartup { at: event.at() });
        }
    }
}

impl BootSession for ServiceBootSession {
    fn watch(&mut self, startups: UnboundedSender<SystemStartup>) {
        if let Err(error) = boot_log::watch(self.on_event(startups)) {
            warn!(
                error = &error as &dyn std::error::Error,
                "cannot watch the Windows Event Log: a start of the computer that keeps this process goes unnoticed"
            );
        }
    }

    fn read(&self) -> ThisBoot {
        this_boot(&self.key.read(), self.arrived().as_ref(), newest)
    }

    /// The key is made also when the boot has no identity to give, so that a later start is not taken for the first.
    fn record(&mut self) -> io::Result<()> {
        let boot = self.arrived().or_else(|| newest().ok().flatten());
        self.key.write(boot.as_ref())
    }
}

/// The log could not be read. Logged.
#[derive(Debug)]
struct LogUnreadable;

fn newest() -> Result<Option<BootId>, LogUnreadable> {
    match boot_log::newest() {
        Ok(event) => Ok(event.map(|event| event.id())),
        Err(error) => {
            warn!(
                error = &error as &dyn std::error::Error,
                "cannot read the start of the computer in the Windows Event Log"
            );
            Err(LogUnreadable)
        }
    }
}

/// Which start this is. `arrived` is a boot event that came while this process ran; without one, `newest` asks the log,
/// and only when the key names a boot.
fn this_boot(
    key: &Recorded,
    arrived: Option<&BootId>,
    newest: impl FnOnce() -> Result<Option<BootId>, LogUnreadable>,
) -> ThisBoot {
    let recorded = match (key, arrived) {
        (Recorded::Absent, _) => return ThisBoot::FirstStart,
        // The event is this boot's, and a key that does not name it is from before.
        (Recorded::Unidentified, Some(_)) => return ThisBoot::FirstStart,
        (Recorded::Unidentified, None) => return ThisBoot::Unknown,
        (Recorded::Boot(recorded), _) => recorded,
    };
    let newest = match arrived {
        Some(event) => Ok(Some(event.clone())),
        None => newest(),
    };
    match newest {
        Ok(Some(newest)) if newest == *recorded => ThisBoot::Restart,
        Ok(Some(_another)) => ThisBoot::FirstStart,
        // The log was cleared since the record.
        Ok(None) => ThisBoot::Restart,
        Err(LogUnreadable) => ThisBoot::Unknown,
    }
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
