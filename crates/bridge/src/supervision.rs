//! What starts a bridge, and how its process ends.

use crate::platform::os;
use crate::target::SessionEvent;

/// What starts a bridge, and so what brings back one that has ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Supervision {
    /// The service manager, at boot and when the bridge is asked for: the SCM on a `StartService`, launchd on a
    /// connection to the socket it holds.
    OnDemand,
    /// launchd, with the job of a release whose plist names no socket. It starts the bridge again however it ends.
    OldJob,
    /// A person, in a terminal.
    Foreground,
}

/// Why a bridge ended without an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceEnd {
    /// A person chose Exit.
    Exit,
    /// Nothing needed it any more.
    NoReason,
    /// It was told to stop: by the service manager, a signal, or the computer's shutdown.
    Signal,
    /// An update restarts it as the next version.
    Cutover,
}

impl ServiceEnd {
    /// The exit code of the process. On macOS launchd starts the job again after any code but 0.
    pub fn exit_code(self) -> i32 {
        match self {
            ServiceEnd::Exit => 0,
            ServiceEnd::NoReason => 0,
            ServiceEnd::Signal => 0,
            ServiceEnd::Cutover => os::CUTOVER_EXIT_CODE,
        }
    }

    /// What the end is to the session. No end is a person's Disconnect.
    pub(crate) fn session_event(self) -> SessionEvent {
        match self {
            ServiceEnd::Exit => SessionEvent::ProcessExiting,
            ServiceEnd::NoReason => SessionEvent::ProcessExiting,
            ServiceEnd::Signal => SessionEvent::ProcessExiting,
            ServiceEnd::Cutover => SessionEvent::CutoverRestart,
        }
    }
}

#[cfg(test)]
#[path = "supervision_tests.rs"]
mod supervision_tests;
