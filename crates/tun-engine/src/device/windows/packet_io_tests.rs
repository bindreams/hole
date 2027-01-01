use std::collections::VecDeque;
use std::sync::Weak;
use std::task::{Wake, Waker};
use std::thread::ThreadId;

use super::*;

const ACCESS_DENIED: i32 = 5;
const HANDLE_EOF: i32 = 38;

type Answer<T> = Box<dyn FnOnce() -> io::Result<T> + Send>;

/// A session that answers as the test states. A read with no stated answer finds nothing.
struct StatedSession {
    reads: Mutex<VecDeque<io::Result<usize>>>,
    /// What the waits come to, in order. A wait blocks until there is one.
    waits: Mutex<std_mpsc::Receiver<Answer<()>>>,
    stop: Mutex<Option<Answer<()>>>,
    seen: std_mpsc::Sender<Seen>,
}

#[derive(Debug, PartialEq)]
enum Seen {
    WaitBegins,
    WaitEnds,
    SessionEnds(ThreadId),
}

impl Packets for StatedSession {
    fn try_read(&self, _buf: &mut [u8]) -> io::Result<usize> {
        let stated = self.reads.lock().unwrap().pop_front();
        stated.unwrap_or_else(|| Err(io::ErrorKind::WouldBlock.into()))
    }

    fn wait(&self) -> io::Result<()> {
        self.seen.send(Seen::WaitBegins).unwrap();
        let answer = self.waits.lock().unwrap().recv().expect("the test holds the sender");
        self.seen.send(Seen::WaitEnds).unwrap();
        answer()
    }

    fn stop_waits(&self) -> io::Result<()> {
        let stop = self.stop.lock().unwrap().take().expect("stopped once");
        stop()
    }
}

impl Drop for StatedSession {
    fn drop(&mut self) {
        let _ = self.seen.send(Seen::SessionEnds(std::thread::current().id()));
    }
}

struct Rig {
    reader: Reader<StatedSession>,
    session: Weak<StatedSession>,
    waits: std_mpsc::Sender<Answer<()>>,
    seen: std_mpsc::Receiver<Seen>,
}

impl Rig {
    /// A reader whose drop ends the wait that runs.
    fn new() -> Self {
        let (waits, rx) = std_mpsc::channel::<Answer<()>>();
        let stop = waits.clone();
        Self::with_stop(waits, rx, move || {
            let _ = stop.send(Box::new(|| Err(io::Error::other("stopped"))));
            Ok(())
        })
    }

    fn with_stop(
        waits: std_mpsc::Sender<Answer<()>>,
        rx: std_mpsc::Receiver<Answer<()>>,
        stop: impl FnOnce() -> io::Result<()> + Send + 'static,
    ) -> Self {
        let (tx, seen) = std_mpsc::channel();
        let session = Arc::new(StatedSession {
            reads: Mutex::default(),
            waits: Mutex::new(rx),
            stop: Mutex::new(Some(Box::new(stop))),
            seen: tx,
        });
        Self {
            session: Arc::downgrade(&session),
            reader: Reader::over(session).unwrap(),
            waits,
            seen,
        }
    }

    fn read_finds(&self, answer: io::Result<usize>) {
        self.session.upgrade().unwrap().reads.lock().unwrap().push_back(answer);
    }

    fn poll_read(&self) -> Poll<io::Result<usize>> {
        self.reader
            .poll_read(&mut Context::from_waker(Waker::noop()), &mut [0; 1500])
    }

    async fn read(&self) -> io::Result<usize> {
        std::future::poll_fn(|cx| self.reader.poll_read(cx, &mut [0; 1500])).await
    }
}

#[skuld::test]
fn a_read_that_finds_the_ring_ended_is_the_end_of_the_session() {
    for (code, ended) in [(HANDLE_EOF, true), (ACCESS_DENIED, false)] {
        let rig = Rig::new();
        rig.read_finds(Err(io::Error::from_raw_os_error(code)));
        let Poll::Ready(Err(e)) = rig.poll_read() else {
            panic!("code {code}: the read does not wait");
        };
        assert_eq!(SessionEnded::is(&e), ended, "code {code}: {e:?}");
    }
}

/// Tells the test that the read was woken.
struct Woken(std_mpsc::Sender<()>);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        let _ = self.0.send(());
    }
}

/// A wait that is over makes the read look again, and wait again when there is still nothing.
#[skuld::test]
fn a_read_waits_as_often_as_it_finds_nothing() {
    let rig = Rig::new();
    let (tx, woken) = std_mpsc::channel();
    let waker = Waker::from(Arc::new(Woken(tx)));
    let poll_read = || {
        let mut cx = Context::from_waker(&waker);
        rig.reader.poll_read(&mut cx, &mut [0; 1500])
    };

    assert!(poll_read().is_pending());
    rig.waits.send(Box::new(|| Ok(()))).unwrap();
    woken.recv().unwrap();
    assert!(poll_read().is_pending());
    rig.read_finds(Ok(7));
    assert!(matches!(poll_read(), Poll::Ready(Ok(7))));

    // The close ends the second wait.
    drop(rig.reader);
    let waits = rig.seen.try_iter().filter(|seen| *seen == Seen::WaitBegins).count();
    assert_eq!(waits, 2);
}

#[skuld::test]
async fn a_wait_that_fails_fails_the_read() {
    let rig = Rig::new();
    rig.waits
        .send(Box::new(|| Err(io::Error::from_raw_os_error(ACCESS_DENIED))))
        .unwrap();
    assert_eq!(rig.read().await.unwrap_err().raw_os_error(), Some(ACCESS_DENIED));
}

/// The adapter closes and the device's identity goes after the session, on the thread that drops the device.
#[skuld::test]
fn a_close_ends_the_wait_and_then_the_session() {
    let here = std::thread::current().id();
    for reads in [false, true] {
        let rig = Rig::new();
        if reads {
            assert!(rig.poll_read().is_pending());
            assert_eq!(rig.seen.recv(), Ok(Seen::WaitBegins));
        }

        drop(rig.reader);

        let expected = match reads {
            false => vec![Seen::SessionEnds(here)],
            true => vec![Seen::WaitEnds, Seen::SessionEnds(here)],
        };
        assert_eq!(
            rig.seen.try_iter().collect::<Vec<_>>(),
            expected,
            "a read waits: {reads}"
        );
    }
}

/// The close gives up, and the wait still has its session.
#[skuld::test]
fn a_wait_that_cannot_be_stopped_keeps_its_session() {
    let (waits, rx) = std_mpsc::channel::<Answer<()>>();
    let rig = Rig::with_stop(waits, rx, || Err(io::Error::from_raw_os_error(ACCESS_DENIED)));
    assert!(rig.poll_read().is_pending());
    assert_eq!(rig.seen.recv(), Ok(Seen::WaitBegins));

    drop(rig.reader);
    assert!(rig.session.upgrade().is_some(), "the wait runs on");

    rig.waits.send(Box::new(|| Ok(()))).unwrap();
    assert_eq!(rig.seen.recv(), Ok(Seen::WaitEnds));
    assert!(matches!(rig.seen.recv(), Ok(Seen::SessionEnds(_))));
}

#[skuld::test]
async fn a_panic_of_the_wait_is_not_lost() {
    let rig = Rig::new();
    rig.waits.send(Box::new(|| panic!("the wait panics"))).unwrap();
    assert!(rig.read().await.is_err());

    let reader = rig.reader;
    let closed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(reader)));

    assert!(closed.is_err(), "the close passes the panic on");
}
