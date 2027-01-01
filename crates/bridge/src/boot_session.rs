//! Tells a boot's first start of the bridge from a later one: "On system startup" applies to the first only.

use std::fmt;
use std::io;
use std::sync::Arc;

use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;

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
    /// When the system reported it.
    pub asleep: TimeAsleep,
}

/// How long the computer has been asleep, in hibernation or turned off in all, since its kernel started. It stands still
/// while the computer runs, and setting the clock does not change it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct TimeAsleep(pub(crate) u64);

/// The computer's boot, and the record of the last one a bridge started in.
pub trait BootSession: Send + Sync {
    /// From now on, sends each [`SystemStartup`] this process lives through, and [`Self::read`] and [`Self::record`]
    /// are about the boot of the latest. Called once, and returns at once. `ready` fires, or is dropped, once the system
    /// has said which boot this is or failed to, which can take for ever. A failure is logged.
    fn watch(&self, startups: UnboundedSender<SystemStartup>, ready: oneshot::Sender<()>);

    /// Changes nothing, and does not wait for what [`Self::watch`] asks. The cause of a [`ThisBoot::Unknown`] is logged.
    fn read(&self) -> ThisBoot;

    /// Records that a bridge has started in this boot. Does not wait for what [`Self::watch`] asks.
    fn record(&self) -> io::Result<()>;

    fn time_asleep(&self) -> TimeAsleep;
}

pub type SharedBootSession = Arc<dyn BootSession>;

/// Records the boot of `session` if `this_boot`, which was read from it, needs that. A failure is logged.
pub(crate) fn record_if_needed(session: &dyn BootSession, this_boot: ThisBoot) {
    if !this_boot.needs_record() {
        return;
    }
    if let Err(error) = session.record() {
        tracing::error!(
            error = &error as &dyn std::error::Error,
            "could not record that a bridge started in this boot; a later start may apply the startup choice again"
        );
    }
}

/// For a bridge that a person runs: each of its starts applies "On system startup".
pub struct EveryStart;

impl BootSession for EveryStart {
    /// Nothing is sent. Such a bridge ends when the person signs out, which every shutdown does.
    fn watch(&self, _startups: UnboundedSender<SystemStartup>, _ready: oneshot::Sender<()>) {}

    fn read(&self) -> ThisBoot {
        ThisBoot::FirstStart
    }

    fn record(&self) -> io::Result<()> {
        Ok(())
    }

    /// It lives through no start of the computer, so nothing is ordered by this.
    fn time_asleep(&self) -> TimeAsleep {
        TimeAsleep::default()
    }
}
