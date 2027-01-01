//! The wait that tells a lost adapter from one that only lacks an IP interface. No question to the system does: a
//! removal takes the interface away before the adapter itself stops answering, and a program or a policy can switch IPv4
//! or IPv6 off for an adapter that stays.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tracing::warn;

use crate::error::DeviceError;

#[cfg(test)]
#[path = "interface_tests.rs"]
mod interface_tests;

/// How long an interface is waited for. It may never come, so when the time is up nothing is concluded from it but
/// that it did not come.
pub const INTERFACE_BOUND: Duration = Duration::from_secs(5);

/// The cause inside the [`io::Error`] of a read from a device whose session something outside this program ended: the
/// adapter was removed or disabled.
#[derive(Debug, thiserror::Error)]
#[error("the operating system ended the session on the network adapter")]
pub struct SessionEnded(#[source] pub io::Error);

impl SessionEnded {
    /// Whether the read that failed with `e` found the session ended.
    pub fn is(e: &io::Error) -> bool {
        e.get_ref().is_some_and(|cause| cause.is::<Self>())
    }
}

/// Resolves once an interface is there.
pub type Appearance = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The interfaces that a device needs and does not have as they were set up.
pub struct Missing {
    /// Whether the IPv4 one is not there at all.
    pub ipv4: bool,
    /// Resolves once those that are not there have come, set up or not. One that comes before the first poll is not
    /// missed. Never resolves when all are there and one is only without its address: it is back, or about to go with
    /// the whole adapter, and only the end of the session tells which.
    pub back: Appearance,
}

/// The IP interfaces that an open device needs.
pub trait Interfaces: Send + Sync {
    /// `None` when all of them have been there since they were set up. One that went away and came back is missing: it
    /// has lost its address and its routes.
    fn missing(&self) -> Option<Missing>;
}

/// The [`Interfaces`] of a system that takes none away from an open device.
#[derive(Debug, Clone, Copy)]
pub struct AlwaysThere;

impl Interfaces for AlwaysThere {
    fn missing(&self) -> Option<Missing> {
        None
    }
}

/// How [`wait_for_interface`] ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Waited<E> {
    /// The interface is there.
    Appeared,
    /// The session ended first, as `E` tells.
    Ended(E),
    /// [`INTERFACE_BOUND`] passed without either.
    Neither,
}

/// Waits for an interface and for the `end` of the session, whichever comes first. With `None` the interface is there
/// already: then this does not wait, and tells only whether the session has ended.
pub async fn wait_for_interface<E>(appearance: Option<Appearance>, end: impl Future<Output = E>) -> Waited<E> {
    let Some(appearance) = appearance else {
        return tokio::select! {
            biased;
            e = end => Waited::Ended(e),
            () = std::future::ready(()) => Waited::Appeared,
        };
    };
    tokio::select! {
        biased;
        e = end => Waited::Ended(e),
        () = appearance => Waited::Appeared,
        () = tokio::time::sleep(INTERFACE_BOUND) => Waited::Neither,
    }
}

/// What the failure `e` of a step on an open device comes from: [`DeviceError::Lost`] when the system ended the session
/// that `io` reads, [`DeviceError::NoIpv4`] when the device has no IPv4, and otherwise `e`.
pub(crate) async fn step_failed(
    interfaces: &dyn Interfaces,
    io: &mut (impl AsyncRead + Unpin),
    e: DeviceError,
) -> DeviceError {
    let (ipv4, back) = match interfaces.missing() {
        Some(missing) => (missing.ipv4, Some(missing.back)),
        None => (false, None),
    };
    match wait_for_interface(back, session_end(io)).await {
        Waited::Ended(end) if SessionEnded::is(&end) => DeviceError::Lost(Box::new(e)),
        Waited::Neither if ipv4 => {
            warn!(
                error = &e as &dyn std::error::Error,
                "a step on the TUN adapter failed, and the adapter has no IPv4"
            );
            DeviceError::NoIpv4
        }
        Waited::Ended(_) | Waited::Appeared | Waited::Neither => e,
    }
}

/// The end of the session that `io` reads, for the time before the packet engine reads it: drops every packet until a
/// read fails.
pub(crate) async fn session_end(io: &mut (impl AsyncRead + Unpin)) -> io::Error {
    let mut packet = vec![0; usize::from(u16::MAX)];
    loop {
        match io.read(&mut packet).await {
            Ok(0) => return io::ErrorKind::UnexpectedEof.into(),
            Ok(_) => {}
            Err(e) => return e,
        }
    }
}
