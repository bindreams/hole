//! Word that the machine's routes or interfaces changed.

use std::io;

#[cfg(target_os = "macos")]
#[path = "net_change/macos.rs"]
mod platform;
#[cfg(target_os = "windows")]
#[path = "net_change/windows.rs"]
mod platform;

/// A subscription to the changes of the machine's routes and interfaces.
///
/// It says that something may have changed, never what: read the state after each wake. Subscribe before the first
/// read, and no announced change falls between a read and the next wait.
///
/// **A change can go unannounced on macOS**: the kernel drops a message it has no room for, and says so nowhere. So
/// the reader must also read the state again at a steady pace.
pub struct NetChanges(platform::Source);

impl NetChanges {
    /// Subscribes. Changes count from here on, whether or not [`next`](Self::next) is waiting. Call it in a Tokio
    /// runtime with I/O enabled: it panics elsewhere on macOS.
    pub fn subscribe() -> io::Result<Self> {
        platform::Source::open().map(Self)
    }

    /// Returns once a change was announced since the subscription or the last return; several may be answered as one.
    /// On macOS a change can go unannounced, so the reader must also read the state again at a steady pace.
    /// Cancel-safe: a dropped wait loses no change. After an error a change may have been missed.
    pub async fn next(&mut self) -> io::Result<()> {
        self.0.changed().await
    }
}

#[cfg(test)]
#[path = "net_change_tests.rs"]
mod net_change_tests;
