//! The packets of a wintun session.

use std::io;
use std::pin::Pin;
use std::sync::{mpsc as std_mpsc, Arc, Mutex, PoisonError};
use std::task::{ready, Context, Poll};
use std::thread::JoinHandle;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tracing::error;
use windows::Win32::Foundation::ERROR_HANDLE_EOF;
use wintun_bindings::{Adapter, Session};

use crate::device::identity::NameSource;
use crate::device::interface::SessionEnded;
use crate::device::windows::network::HoleNetwork;
use crate::device::wintun;

#[cfg(test)]
#[path = "packet_io_tests.rs"]
mod packet_io_tests;

/// The packet I/O of a wintun adapter. It holds the only session and, through it, the only handle of the adapter: its
/// drop ends the session and then closes the adapter, which removes one that this program created.
pub struct PacketIo {
    reader: Reader<AdapterSession>,
}

/// The session, which holds the adapter. Fields drop in declaration order, so Windows forgets the network once the
/// adapter has closed, also when the waiting thread is the last to let go of this.
struct AdapterSession {
    session: Arc<Session>,
    _network: Option<HoleNetwork>,
}

impl PacketIo {
    /// With `network`, which is for Hole's own adapter, the close also deletes what Windows remembers of it as a network.
    pub(super) fn over(session: Arc<Session>, network: Option<HoleNetwork>) -> io::Result<Self> {
        let session = AdapterSession {
            session,
            _network: network,
        };
        let reader = Reader::over(Arc::new(session))?;
        Ok(Self { reader })
    }

    fn session(&self) -> &Arc<Session> {
        &self.reader.session.session
    }

    /// The adapter. A copy that is kept delays its close.
    pub(super) fn adapter(&self) -> Arc<Adapter> {
        self.session().get_adapter()
    }

    pub(crate) fn luid(&self) -> u64 {
        wintun::luid(&self.adapter())
    }

    /// Reads one packet. One read at a time.
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        std::future::poll_fn(|cx| self.reader.poll_read(cx, buf)).await
    }

    /// Writes one packet.
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn send(&self, packet: &[u8]) -> io::Result<usize> {
        self.write(packet)
    }

    fn write(&self, packet: &[u8]) -> io::Result<usize> {
        let size = u16::try_from(packet.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut slot = self.session().allocate_send_packet(size)?;
        slot.bytes_mut().copy_from_slice(packet);
        self.session().send_packet(slot);
        Ok(packet.len())
    }
}

impl NameSource for PacketIo {
    fn tun_name(&self) -> io::Result<String> {
        self.adapter().get_name().map_err(io::Error::from)
    }
}

impl AsyncRead for PacketIo {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let size = ready!(self.reader.poll_read(cx, buf.initialize_unfilled()))?;
        buf.advance(size);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for PacketIo {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(self.write(buf))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Only the drop closes the session.
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// Reader ==============================================================================================================

/// What a [`Reader`] needs of a packet session.
trait Packets: Send + Sync + 'static {
    /// Reads one packet, or fails with [`io::ErrorKind::WouldBlock`] when none has arrived.
    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize>;

    /// Blocks until there may be something to read, or until [`stop_waits`](Self::stop_waits).
    fn wait(&self) -> io::Result<()>;

    /// Ends the wait that runs, and every later one as it begins.
    fn stop_waits(&self) -> io::Result<()>;
}

impl Packets for AdapterSession {
    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.session.try_recv(buf)
    }

    fn wait(&self) -> io::Result<()> {
        Ok(self.session.wait_read()?)
    }

    fn stop_waits(&self) -> io::Result<()> {
        Ok(self.session.shutdown()?)
    }
}

/// Reads a session from async code. The blocking waits run on a thread that owns a reference to the session, so no wait
/// outlives the session's events. The drop joins that thread: the session then ends on the thread that drops this.
struct Reader<S: Packets> {
    waits: Mutex<Waits>,
    /// Taken by the drop.
    waiter: Option<JoinHandle<()>>,
    session: Arc<S>,
}

/// The reader's side of the waiting thread.
struct Waits {
    /// Each message asks for one wait. `None` once the reader drops, which ends the thread.
    asks: Option<std_mpsc::Sender<()>>,
    answers: mpsc::UnboundedReceiver<io::Result<()>>,
    /// Whether an answer is still to come. A read that was dropped leaves it to the next one.
    asked: bool,
}

impl<S: Packets> Reader<S> {
    fn over(session: Arc<S>) -> io::Result<Self> {
        let (asks, asked) = std_mpsc::channel();
        let (answer, answers) = mpsc::unbounded_channel();
        let waited_on = Arc::clone(&session);
        let waiter = std::thread::Builder::new().name("wintun-wait".into()).spawn(move || {
            while let Ok(()) = asked.recv() {
                // The reader outlives this thread.
                let _ = answer.send(waited_on.wait());
            }
        })?;
        Ok(Self {
            waits: Mutex::new(Waits {
                asks: Some(asks),
                answers,
                asked: false,
            }),
            waiter: Some(waiter),
            session,
        })
    }

    fn poll_read(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        loop {
            match self.session.try_read(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => ready!(self.poll_wait(cx))?,
                answer => return Poll::Ready(answer.map_err(read_error)),
            }
        }
    }

    fn poll_wait(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut waits = self.waits.lock().expect("nothing panics under this lock");
        if !waits.asked {
            let asks = waits.asks.as_ref().expect("only the drop takes it");
            if asks.send(()).is_err() {
                return Poll::Ready(Err(waiter_is_gone()));
            }
            waits.asked = true;
        }
        let answer = ready!(waits.answers.poll_recv(cx));
        waits.asked = false;
        Poll::Ready(answer.unwrap_or_else(|| Err(waiter_is_gone())))
    }
}

/// Only a panic ends the waiting thread before the drop, which passes it on.
fn waiter_is_gone() -> io::Error {
    io::Error::other("the thread that waits for packets has panicked")
}

impl<S: Packets> Drop for Reader<S> {
    fn drop(&mut self) {
        // The thread ends only once this is gone, so a panic under the lock must not keep it.
        self.waits.get_mut().unwrap_or_else(PoisonError::into_inner).asks = None;
        if let Err(e) = self.session.stop_waits() {
            // A join could block forever. The thread keeps the session open for as long as it waits.
            error!(
                error = &e as &dyn std::error::Error,
                "cannot stop the wait for packets; the adapter stays open"
            );
            return;
        }
        let waiter = self.waiter.take().expect("only the drop takes it");
        if let Err(panic) = waiter.join() {
            if !std::thread::panicking() {
                std::panic::resume_unwind(panic);
            }
        }
    }
}

/// The failure `e` of a read, as [`SessionEnded`] when it is wintun's word that the session is over. Only a read says so
/// surely: the driver also marks the ring of the writes as ended after a malformed packet.
fn read_error(e: io::Error) -> io::Error {
    if e.raw_os_error() != Some(ERROR_HANDLE_EOF.0 as i32) {
        return e;
    }
    io::Error::other(SessionEnded(e))
}
