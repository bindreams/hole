//! Word that the machine's routes or interfaces changed.

use std::future::Future;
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
/// **A change can go unannounced on macOS**, so the reader must also read the state again at a steady pace, whether or
/// not a session is up. The kernel does not tell of:
///
/// - a change whose message it has no room for;
/// - before xnu 12377.101 (macOS 15 and early macOS 26), redirects, and IPv6 default and on-link routes. A wake on
///   joining a network comes before its general IPv6 default route is there;
/// - the routes it purges with a removed interface, on every version.
///
/// Windows does not tell of a new MTU: read it when it is needed.
pub struct NetChanges(platform::Source);

impl NetChanges {
    /// Subscribes. Changes count from here on, whether or not [`next`](Self::next) is waiting. Call it in a Tokio
    /// runtime with I/O enabled: it panics elsewhere on macOS.
    pub fn subscribe() -> io::Result<Self> {
        platform::Source::open().map(Self)
    }

    /// Returns once a change was announced since the subscription or the last return; several may be answered as one.
    /// Cancel-safe: a dropped wait loses no change. After an error a change may have been missed.
    pub async fn next(&mut self) -> io::Result<()> {
        self.0.changed().await
    }
}

/// What [`Routing::net_changes`](crate::routing::Routing::net_changes) gives: [`NetChanges`], or what a test states.
pub trait NetWatch: Send {
    /// [`NetChanges::next`], with its contract.
    fn next(&mut self) -> impl Future<Output = io::Result<()>> + Send;
}

impl NetWatch for NetChanges {
    async fn next(&mut self) -> io::Result<()> {
        NetChanges::next(self).await
    }
}

#[cfg(test)]
#[path = "net_change_tests.rs"]
mod net_change_tests;
