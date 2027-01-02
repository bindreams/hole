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

/// The end of the session on an open device, with what its reader says of it.
#[derive(Debug, PartialEq, Eq)]
pub enum SessionEnd<E> {
    /// The operating system took the adapter.
    AdapterLost(E),
    /// The reader stopped for another reason.
    Other(E),
}

impl From<SessionEnd<io::Error>> for DeviceError {
    fn from(end: SessionEnd<io::Error>) -> Self {
        match end {
            SessionEnd::AdapterLost(e) => DeviceError::Lost(Box::new(e)),
            SessionEnd::Other(e) => DeviceError::TunOpen(e),
        }
    }
}

/// What an open device is like: the answer of [`condition`].
#[derive(Debug, PartialEq, Eq)]
pub enum Condition<E> {
    /// Its session has ended.
    Ended(SessionEnd<E>),
    /// Its session goes on, and every interface it needs is there.
    Whole,
    /// Its session goes on, and it had no IPv4 interface for all of [`INTERFACE_BOUND`].
    NoIpv4,
    /// Its session goes on, and something other than the IPv4 interface stayed away for all of [`INTERFACE_BOUND`].
    Incomplete,
}

/// What a device is like that misses `missing`, and whose session ends with `end`. The one place that tells a lost
/// adapter from one that lacks an interface: for that it waits until what is missing has come, the session has ended or
/// [`INTERFACE_BOUND`] has passed, whichever comes first. With nothing missing it does not wait.
pub async fn condition<E>(missing: Option<Missing>, end: impl Future<Output = SessionEnd<E>>) -> Condition<E> {
    let Some(Missing { ipv4, back }) = missing else {
        return tokio::select! {
            biased;
            end = end => Condition::Ended(end),
            () = std::future::ready(()) => Condition::Whole,
        };
    };
    tokio::select! {
        biased;
        end = end => Condition::Ended(end),
        () = back => Condition::Whole,
        () = tokio::time::sleep(INTERFACE_BOUND) => match ipv4 {
            true => Condition::NoIpv4,
            false => Condition::Incomplete,
        },
    }
}

/// What the failure `e` of a step on an open device comes from. `Ok(e)`: from the step itself. `Err`: from the device,
/// which is [`DeviceError::Lost`] or has [`DeviceError::NoIpv4`]. `io` reads the session.
pub(crate) async fn step_failed<E>(
    interfaces: &dyn Interfaces,
    io: &mut (impl AsyncRead + Unpin),
    e: E,
) -> Result<E, DeviceError>
where
    E: std::error::Error + Send + Sync + 'static,
{
    match condition(interfaces.missing(), session_end(io)).await {
        Condition::Ended(SessionEnd::AdapterLost(_)) => Err(DeviceError::Lost(Box::new(e))),
        Condition::Ended(SessionEnd::Other(end)) => {
            warn!(
                error = &end as &dyn std::error::Error,
                "a step on the TUN adapter failed, and so does the read of its packets"
            );
            Ok(e)
        }
        Condition::NoIpv4 => {
            warn!(
                error = &e as &dyn std::error::Error,
                "a step on the TUN adapter failed, and the adapter has no IPv4"
            );
            Err(DeviceError::NoIpv4)
        }
        Condition::Whole | Condition::Incomplete => Ok(e),
    }
}

/// The end of the session that `io` reads, for the time before the packet engine reads it: drops every packet until a
/// read fails.
pub(crate) async fn session_end(io: &mut (impl AsyncRead + Unpin)) -> SessionEnd<io::Error> {
    let mut packet = vec![0; usize::from(u16::MAX)];
    loop {
        match io.read(&mut packet).await {
            Ok(0) => return SessionEnd::Other(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) => {}
            Err(e) if SessionEnded::is(&e) => return SessionEnd::AdapterLost(e),
            Err(e) => return SessionEnd::Other(e),
        }
    }
}
