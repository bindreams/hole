//! `TcpFlow` — per-TCP-connection byte stream handed to the caller's `Router`.
//!
//! The engine relays data between smoltcp TCP sockets and per-connection
//! `Router::route_tcp` tasks through a pair of channels. This adapter
//! presents standard `AsyncRead` / `AsyncWrite` to the Router, plus a
//! [`TcpFlow::peek`] helper for SNI / HTTP-Host style sniffing before the
//! caller decides how to dispatch.
//!
//! Write side uses [`tokio_util::sync::PollSender`] to implement
//! `AsyncWrite::poll_write` without requiring an async context.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::time::Instant;
use tokio_util::sync::PollSender;

/// Capacity, in messages, of each channel on the driver ↔ handler data path.
const CHANNEL_CAPACITY: usize = 64;

/// How a client's connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientEnd {
    /// The client had finished sending: its FIN arrived. A client that closes cleanly also ends in a reset, when an
    /// answer or a keep-alive reaches its system afterwards.
    Finished,
    /// The client had not finished sending: it reset the connection, fell silent, or opened a new one from the same
    /// address.
    Reset,
}

/// What a [`ClientSide`] leaves its flow as it ends.
struct Farewell {
    end: ClientEnd,
    /// What the client sent and nobody had passed on yet.
    rest: Vec<u8>,
}

/// The client's side of a [`TcpFlow`], held by whoever moves the client's bytes: the driver, or a test in its place.
///
/// Dropping it without [`end`](Self::end) counts as a [`ClientEnd::Reset`].
pub struct ClientSide {
    /// `None` once the client has finished sending.
    to_router: Option<mpsc::Sender<Vec<u8>>>,
    from_router: mpsc::Receiver<Vec<u8>>,
    farewell: watch::Sender<Option<Farewell>>,
}

impl ClientSide {
    /// Pass on bytes the client sent. Fails if the flow holds as much as it can, or is gone.
    ///
    /// Must not be called after [`finish_sending`](Self::finish_sending).
    pub fn try_send(&self, bytes: Vec<u8>) -> Result<(), mpsc::error::TrySendError<Vec<u8>>> {
        let to_router = self.to_router.as_ref().expect("the client has not finished sending");
        to_router.try_send(bytes)
    }

    /// The client's FIN has arrived and every byte before it was passed on, which ends the flow's reads. The client may
    /// still wait for the answer.
    pub fn finish_sending(&mut self) {
        self.to_router = None;
    }

    pub fn has_finished_sending(&self) -> bool {
        self.to_router.is_none()
    }

    /// Take the Router's next bytes, if any wait. `Disconnected` once the Router has ended its side.
    pub fn try_recv(&mut self) -> Result<Vec<u8>, mpsc::error::TryRecvError> {
        self.from_router.try_recv()
    }

    /// The client's connection is gone. The flow reads `rest` after everything already passed on, then its end.
    pub fn end(self, end: ClientEnd, rest: Vec<u8>) {
        debug_assert!(
            self.to_router.is_some() || (end == ClientEnd::Finished && rest.is_empty()),
            "a client that has finished sending has nothing left to send, and its end is `Finished`"
        );
        // Before the channels close with `self`, so that whoever finds one closed finds the message.
        self.farewell.send_replace(Some(Farewell { end, rest }));
    }
}

/// Async read/write adapter backed by mpsc channels. The engine's driver
/// holds the other side, a [`ClientSide`], and relays data between this flow
/// and the smoltcp TCP socket. Consumers get a standard byte stream plus
/// an opt-in `peek(n, timeout)` helper for protocol sniffing.
pub struct TcpFlow {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: PollSender<Vec<u8>>,
    read_buf: BytesMut,
    farewell: watch::Receiver<Option<Farewell>>,
    /// Whether `read_buf` has been given the farewell's bytes.
    rest_taken: bool,
    /// Engine-owned semaphore limiting total concurrent peeks across all
    /// flows. Acquired for the duration of each `peek` call so a
    /// pathological caller can't tie up unbounded memory in buffered
    /// peeks. Not used by `AsyncRead::poll_read`.
    sniffer_sem: Arc<Semaphore>,
}

impl TcpFlow {
    /// Create a new flow and the client's side of it.
    pub fn new(sniffer_sem: Arc<Semaphore>) -> (Self, ClientSide) {
        let (to_router, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let (tx, from_router) = mpsc::channel(CHANNEL_CAPACITY);
        let (farewell_tx, farewell) = watch::channel(None);

        let flow = Self {
            rx,
            tx: PollSender::new(tx),
            read_buf: BytesMut::new(),
            farewell,
            rest_taken: false,
            sniffer_sem,
        };
        let client = ClientSide {
            to_router: Some(to_router),
            from_router,
            farewell: farewell_tx,
        };

        (flow, client)
    }

    /// Peek at up to `n` bytes of the first payload, waiting up to
    /// `timeout`. A timeout is **not** an error — the returned slice is
    /// whatever arrived in the window (possibly empty).
    ///
    /// The data is buffered internally, so subsequent `read` calls see
    /// these bytes first, then continue with any later data. Calling
    /// `peek` twice returns the same buffer (extended if more data
    /// arrived since the previous call).
    ///
    /// Acquires an engine-level permit for the duration of the call; a
    /// bounded number of concurrent peeks are allowed across all flows
    /// (`EngineConfig::max_sniffers`). Blocks waiting for a permit if the
    /// budget is exhausted.
    pub async fn peek(&mut self, n: usize, timeout: Duration) -> io::Result<&[u8]> {
        let _permit = self
            .sniffer_sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| io::Error::other("sniffer semaphore closed"))?;

        let deadline = Instant::now() + timeout;
        while self.read_buf.len() < n {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, self.rx.recv()).await {
                Ok(Some(data)) => self.read_buf.extend_from_slice(&data),
                Ok(None) => {
                    if !self.take_rest() {
                        break; // the client's end — return what we have
                    }
                }
                Err(_) => break, // timeout — return what we have
            }
        }
        let up_to = n.min(self.read_buf.len());
        Ok(&self.read_buf[..up_to])
    }

    /// How the client's connection ends, once it does. A client that has only finished sending is still there.
    ///
    /// Resolves at once: it waits neither for the flow to be read nor for its writes to be shut down. Does not borrow the
    /// flow, so both can go on meanwhile.
    pub fn client_end(&self) -> impl Future<Output = ClientEnd> + Send + 'static {
        let mut farewell = self.farewell.clone();
        async move {
            match farewell.wait_for(Option::is_some).await {
                Ok(farewell) => farewell.as_ref().expect("waited for `Some`").end,
                Err(_) => ClientEnd::Reset,
            }
        }
    }

    /// Whether bytes from the client wait to be read. Once [`client_end`](Self::client_end) has resolved, none can
    /// follow.
    pub fn has_unread(&self) -> bool {
        !self.read_buf.is_empty()
            || !self.rx.is_empty()
            || (!self.rest_taken && self.farewell.borrow().as_ref().is_some_and(|f| !f.rest.is_empty()))
    }

    /// Move the farewell's bytes into `read_buf`, once `rx` has ended. Returns whether there were any.
    fn take_rest(&mut self) -> bool {
        if self.rest_taken {
            return false;
        }
        let farewell = self.farewell.borrow();
        let Some(farewell) = farewell.as_ref() else {
            return false;
        };
        self.read_buf.extend_from_slice(&farewell.rest);
        self.rest_taken = true;
        !farewell.rest.is_empty()
    }
}

impl AsyncRead for TcpFlow {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            // Drain the internal buffer first.
            if !self.read_buf.is_empty() {
                let n = std::cmp::min(self.read_buf.len(), buf.remaining());
                buf.put_slice(&self.read_buf.split_to(n));
                return Poll::Ready(Ok(()));
            }

            // Try to receive new data from the driver.
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(data)) => {
                    let n = std::cmp::min(data.len(), buf.remaining());
                    buf.put_slice(&data[..n]);
                    if n < data.len() {
                        self.read_buf.extend_from_slice(&data[n..]);
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(None) => {
                    if !self.take_rest() {
                        // Channel closed and nothing left = EOF.
                        return Poll::Ready(Ok(()));
                    }
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for TcpFlow {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Reserve capacity in the PollSender.
        match self.tx.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                let data = buf.to_vec();
                let len = data.len();
                self.tx
                    .send_item(data)
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "channel closed"))?;
                Poll::Ready(Ok(len))
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "channel closed"))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Channels don't need flushing.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tx.close();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
#[path = "tcp_flow_tests.rs"]
mod tcp_flow_tests;
