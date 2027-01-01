//! Tells whether "On system startup" is due: it applies once each time the computer is turned on, and not over what the
//! person did since.

use std::io;
use std::sync::Arc;

use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;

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
    /// The system or the record does not tell. Whoever found that logged why.
    Unknown,
}

/// What the system calls one start of the computer. Compared, and never read for what it says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootId(String);

impl BootId {
    fn as_str(&self) -> &str {
        &self.0
    }
}

/// The system tells of a start of the computer that it had not told this process of: Windows "Shut down" can keep a
/// running service for the next power-on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemStartup;

/// The computer's power-ons, and the record of the last one whose startup choice was handled.
pub trait BootSession: Send + Sync {
    /// Asks the system for the latest power-on, which [`Self::settle`] is about, and from then on sends each
    /// [`SystemStartup`]. Called once, and returns at once. `ready` fires, or is dropped, once the system has answered or
    /// failed to, which can take for ever. A failure is logged.
    fn watch(&self, startups: UnboundedSender<SystemStartup>, ready: oneshot::Sender<()>);

    /// Notes that the person gives a command now. Called before the command has any effect.
    fn note_command(&self) -> io::Result<()>;

    /// Decides whether the startup choice is due, and has `carry_out` act on that. The power-on that the decision was
    /// about, and no later one, is then recorded as handled: if `carry_out` returns that it applied the choice, or if a
    /// command stands over it. Calls `carry_out` once. Does not wait for what [`Self::watch`] asks, and logs its failures.
    ///
    /// `commanded`: whether the person gave a command since this process began. It decides where the process cannot have
    /// lived through a power-on; elsewhere the record tells which of the two came first.
    fn settle(&self, commanded: bool, carry_out: &mut dyn FnMut(StartupChoice) -> bool);
}

pub type SharedBootSession = Arc<dyn BootSession>;

/// The power-on could not be recorded as handled.
fn log_unrecorded(error: &(dyn std::error::Error + 'static)) {
    tracing::error!(
        error,
        "could not record that the startup choice was handled; a later start may apply it again"
    );
}

/// For a bridge that a person runs: each of its starts applies "On system startup".
pub struct EveryStart;

impl BootSession for EveryStart {
    /// Nothing is sent. Such a bridge ends when the person signs out, which every shutdown does.
    fn watch(&self, _startups: UnboundedSender<SystemStartup>, _ready: oneshot::Sender<()>) {}

    fn note_command(&self) -> io::Result<()> {
        Ok(())
    }

    fn settle(&self, commanded: bool, carry_out: &mut dyn FnMut(StartupChoice) -> bool) {
        carry_out(match commanded {
            true => StartupChoice::NotDue,
            false => StartupChoice::Due,
        });
    }
}

#[cfg(test)]
#[path = "boot_session_tests.rs"]
mod boot_session_tests;
