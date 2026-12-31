//! Tells a boot's first start of the bridge from a later one: "On system startup" applies to the first only.

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use tokio::sync::mpsc::UnboundedSender;

#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

/// Which start of the bridge this is, in the computer's current boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThisBoot {
    FirstStart,
    Restart,
    /// The record of earlier starts cannot be read. Whoever reads it logs why.
    Unknown,
}

impl ThisBoot {
    /// Whether this start is to be recorded. A record that names this boot stays: a new one could be worse, when the
    /// boot's identity cannot be read any more.
    pub(crate) fn needs_record(self) -> bool {
        match self {
            ThisBoot::FirstStart => true,
            ThisBoot::Restart => false,
            ThisBoot::Unknown => true,
        }
    }
}

/// What the system calls one boot of the computer. Compared, and never read for what it says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootId(String);

impl BootId {
    fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BootId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The computer was started, and this process with it: Windows "Shut down" can keep a running service for the next
/// power-on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemStartup {
    pub at: SystemTime,
}

/// The computer's boot, and the record of the last one a bridge started in. Every call can block.
pub trait BootSession: Send {
    /// From now on, sends each [`SystemStartup`] this process lives through, and [`Self::read`] and [`Self::record`]
    /// are about the boot of the latest. Called once, before the first read: a boot whose start the system reports late
    /// is then either read or sent. A failure is logged.
    fn watch(&mut self, startups: UnboundedSender<SystemStartup>);

    /// Changes nothing. The cause of a [`ThisBoot::Unknown`] is logged.
    fn read(&self) -> ThisBoot;

    /// Records that a bridge has started in this boot.
    fn record(&mut self) -> io::Result<()>;
}

/// A [`BootSession`] as the boot sequence hands it to its blocking tasks.
pub type SharedBootSession = Arc<Mutex<dyn BootSession>>;

/// For a bridge that a person runs: each of its starts applies "On system startup".
pub struct EveryStart;

impl BootSession for EveryStart {
    /// Nothing is sent. Such a bridge ends when the person signs out, which every shutdown does.
    fn watch(&mut self, _startups: UnboundedSender<SystemStartup>) {}

    fn read(&self) -> ThisBoot {
        ThisBoot::FirstStart
    }

    fn record(&mut self) -> io::Result<()> {
        Ok(())
    }
}
