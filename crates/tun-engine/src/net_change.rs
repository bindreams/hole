//! Word that the machine's routes or interfaces changed.

use std::io;

#[path = "net_change/windows.rs"]
mod platform;

/// A subscription to every change of the machine's routes and interfaces.
///
/// It says that something changed, never what: read the state after each wake. Subscribe before the first read, and
/// no change falls between a read and the next wait.
pub struct NetChanges(platform::Source);

impl NetChanges {
    /// Subscribes. Changes count from here on, whether or not [`next`](Self::next) is waiting.
    pub fn subscribe() -> io::Result<Self> {
        platform::Source::open().map(Self)
    }

    /// Returns once something has changed since the subscription or the last return; several changes may be answered
    /// as one. Cancel-safe: a dropped wait loses no change.
    pub async fn next(&mut self) -> io::Result<()> {
        self.0.changed().await
    }
}

#[cfg(test)]
#[path = "net_change_tests.rs"]
mod net_change_tests;
