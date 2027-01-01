//! Whether "On system startup" is due. For the service: once each time the computer is turned on, and not over a command
//! that the person gave since.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;
use tun_engine::routing::state::BootId;

#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

/// Whether the "On system startup" choice is to be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupChoice {
    /// The computer was turned on, and nobody has applied the choice or given a command since.
    Due,
    NotDue,
    /// Not due, and the person gave this process a command that stands. It was carried out, or will be.
    Commanded,
    /// The system or the record does not tell. Whoever found that logged why.
    Unknown,
}

/// The system tells of a start of the computer that it had not told this process of: Windows "Shut down" can keep a
/// running service for the next power-on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemStartup;

/// The computer's power-ons, the record of the last one whose startup choice was handled, and the commands that the person
/// gives this process.
pub trait BootSession: Send + Sync {
    /// Asks the system for the latest power-on, which [`Self::decide`] is about, and from then on sends each
    /// [`SystemStartup`]. Called once, and returns at once. `ready` fires, or is dropped, once the system has answered or
    /// failed to, which can take for ever. A failure is logged.
    fn watch(&self, startups: UnboundedSender<SystemStartup>, ready: oneshot::Sender<()>);

    /// Whether the system could not tell so far of the latest power-on. It is a [`SystemStartup`] once the system tells.
    fn awaits_the_system(&self) -> bool {
        false
    }

    /// Notes that the person gives a command now, for every later [`Self::decide`] of this process. Returns at once.
    fn note_command(&self);

    /// Records the command that was noted last, for a later process. Can block for as long as the disk does. If it fails,
    /// only this process knows of the command.
    fn record_command(&self) -> io::Result<()>;

    /// Whether no bridge has come as far as [`Self::record_recovery`] in this start of the computer, and Hole was not
    /// installed in it. Here, unlike for the startup choice, a power-on with Fast Startup is no start of the computer: it
    /// keeps the kernel ([`this_boot`]). False, once logged, if nothing tells.
    fn is_first_recovery(&self) -> bool;

    /// Records that a bridge has recovered what an earlier one left, and may add routes from now on.
    fn record_recovery(&self) -> io::Result<()>;

    /// Decides whether the startup choice is due. Does not wait for what [`Self::watch`] asks, and logs its failures.
    fn decide(&self) -> StartupDecision<'_>;
}

/// Whether the startup choice is due for the latest power-on, which can be recorded as handled once that is carried out.
#[must_use = "the power-on is not recorded as handled before `carried_out`"]
pub struct StartupDecision<'a> {
    choice: StartupChoice,
    /// Takes whether the choice was applied.
    record: Box<dyn FnOnce(bool) + 'a>,
}

impl<'a> StartupDecision<'a> {
    /// `record` is given whether the choice was applied. It records the power-on that `choice` is about, and no later one,
    /// as handled, if the choice was applied or a command stands over it. It logs its failure.
    pub(crate) fn new(choice: StartupChoice, record: impl FnOnce(bool) + 'a) -> Self {
        Self {
            choice,
            record: Box::new(record),
        }
    }

    pub fn choice(&self) -> StartupChoice {
        self.choice
    }

    /// The decision is carried out. `applied`: whether the startup choice was applied.
    pub fn carried_out(self, applied: bool) {
        (self.record)(applied);
    }
}

pub type SharedBootSession = Arc<dyn BootSession>;

/// The power-on could not be recorded as handled.
fn log_unrecorded(error: &(dyn std::error::Error + 'static)) {
    tracing::error!(
        error,
        "could not record that the startup choice was handled; a later start may apply it again"
    );
}

/// The person's command could not be recorded.
pub(crate) fn log_unrecorded_command(error: &(dyn std::error::Error + 'static)) {
    tracing::error!(
        error,
        "could not record a command; a later process may apply the startup choice over it"
    );
}

/// This start of the computer's kernel. None, once logged, if the system does not tell.
pub(crate) fn this_boot() -> Option<BootId> {
    #[cfg(target_os = "macos")]
    use macos::current_boot;
    #[cfg(target_os = "windows")]
    use windows::current_boot;
    current_boot()
        .inspect_err(|error| {
            tracing::warn!(
                error = error as &dyn std::error::Error,
                "the system does not tell which start of the computer this is"
            );
        })
        .ok()
}

/// A bridge's recovery could not be recorded.
pub(crate) fn log_unrecorded_recovery(error: &(dyn std::error::Error + 'static)) {
    tracing::error!(
        error,
        "could not record that a bridge has run since the computer started; a later one may take itself for the first"
    );
}

/// For a bridge that a person runs: each of its starts applies "On system startup", unless it was given a command first.
#[derive(Default)]
pub struct EveryStart {
    commanded: AtomicBool,
}

impl BootSession for EveryStart {
    /// Nothing is sent. Such a bridge ends when the person signs out, which every shutdown does.
    fn watch(&self, _startups: UnboundedSender<SystemStartup>, _ready: oneshot::Sender<()>) {}

    fn note_command(&self) {
        self.commanded.store(true, Ordering::SeqCst);
    }

    /// No later process asks.
    fn record_command(&self) -> io::Result<()> {
        Ok(())
    }

    /// Other bridges can have used its state folder since the computer started, and nothing records that.
    fn is_first_recovery(&self) -> bool {
        false
    }

    fn record_recovery(&self) -> io::Result<()> {
        Ok(())
    }

    /// Nothing is recorded: no later process asks.
    fn decide(&self) -> StartupDecision<'_> {
        let choice = match self.commanded.load(Ordering::SeqCst) {
            true => StartupChoice::Commanded,
            false => StartupChoice::Due,
        };
        StartupDecision::new(choice, |_applied| {})
    }
}

#[cfg(test)]
#[path = "boot_session_tests.rs"]
mod boot_session_tests;
