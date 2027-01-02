//! When to give up a connection that waits at a socket the service manager holds.
//!
//! Such a socket accepts a connection while no bridge runs, and the service manager then starts one to serve it. A bridge
//! that cannot start ends, and is started again without an end, so the connection never breaks by itself. A connection that
//! a bridge has accepted breaks when that bridge ends and needs none of this.
//!
//! [`no_bridge_serves`] tells when, and [`WatchedStream`] then ends the connection.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::socket::LocalStream;

/// Resolves when a connection that was open before the first poll is to be given up ([`no_bridge_serves`]).
pub type Unserved = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The processes of the installed bridge, of which at most one runs at a time.
pub trait Bridges: Send {
    /// Tells a process from every other, also from a later one with its pid.
    type Id: PartialEq + Send;
    /// Resolves when the process has ended, and at once if it has already.
    type End: Future<Output = io::Result<()>> + Send;

    /// The one that runs now. It may still be found for a moment after its end.
    fn running(&mut self) -> impl Future<Output = io::Result<Option<(Self::Id, Self::End)>>> + Send;

    /// The pace of the looks: no event tells of a start.
    fn pause(&mut self) -> impl Future<Output = ()> + Send {
        // Paced re-check (testing.md class 3): each look reads the processes again.
        tokio::time::sleep(Duration::from_millis(50))
    }
}

/// Resolves when a bridge that started after the first look has ended: it did not take the connection, or had it and broke
/// it.
///
/// The end of the bridge that the first look finds says nothing: an Exit or an update ends it, and the next one takes the
/// connection.
pub async fn no_bridge_serves(mut bridges: impl Bridges) {
    // What the first look that told anything found.
    let mut first = None;
    let mut warned = false;
    let mut warn = |error: io::Error| {
        if !std::mem::replace(&mut warned, true) {
            tracing::warn!(
                error = &error as &dyn std::error::Error,
                "whether the bridge that is started can serve cannot be told; looking again"
            );
        }
    };
    loop {
        match bridges.running().await {
            Err(error) => warn(error),
            Ok(None) => {
                first.get_or_insert(None);
            }
            Ok(Some((id, end))) => {
                let id = Some(id);
                let started_later = first.as_ref().is_some_and(|first| *first != id);
                first.get_or_insert(id);
                match end.await {
                    Ok(()) if started_later => return,
                    Ok(()) => {}
                    Err(error) => warn(error),
                }
            }
        }
        bridges.pause().await;
    }
}

/// No bridge took the connection ([`no_bridge_serves`]). In the error of a read from a [`WatchedStream`].
#[derive(Debug, thiserror::Error)]
#[error("the bridge that was started for the connection has ended")]
pub struct NotServed;

/// A client's connection to the bridge, whose reads fail with [`NotServed`] once it is to be given up. Anything read from
/// it shows that a bridge has it, and ends the watch.
pub struct WatchedStream {
    stream: LocalStream,
    unserved: Option<Unserved>,
}

impl WatchedStream {
    pub fn new(stream: LocalStream, unserved: Option<Unserved>) -> Self {
        Self { stream, unserved }
    }
}

impl AsyncRead for WatchedStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let read = Pin::new(&mut this.stream).poll_read(cx, buf);
        let (Poll::Pending, Some(unserved)) = (&read, &mut this.unserved) else {
            this.unserved = None;
            return read;
        };
        ready!(unserved.as_mut().poll(cx));
        this.unserved = None;
        // The bridge may have answered before it ended, and the runtime may not know of it yet.
        match this.stream.read_now(buf) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Ready(Err(io::Error::other(NotServed))),
            read => Poll::Ready(read),
        }
    }
}

impl AsyncWrite for WatchedStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[path = "unserved_tests.rs"]
mod unserved_tests;
