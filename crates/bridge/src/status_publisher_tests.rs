//! Accessors for `ipc_tests/public_status_tests.rs`, and tests of failed writes.

use std::sync::{mpsc, Mutex, Weak};

use super::*;
use crate::public_status::StatusWriter;

type BeforeWrite = Box<dyn Fn() -> io::Result<()> + Send + Sync>;

/// A real place, and what happens before each write to it, whose error or panic is the write's.
pub(crate) struct HookedPlace {
    writer: StatusWriter,
    before_write: BeforeWrite,
}

impl HookedPlace {
    pub(crate) fn new(writer: StatusWriter, before_write: impl Fn() -> io::Result<()> + Send + Sync + 'static) -> Self {
        let before_write = Box::new(before_write);
        Self { writer, before_write }
    }

    /// One whose writes [`WriteHold::next_write`] holds.
    pub(crate) fn held(writer: StatusWriter) -> (Self, WriteHold) {
        let hold = WriteHold::default();
        let holds = hold.clone();
        let place = Self::new(writer, move || {
            let held = holds.0.lock().unwrap().take();
            if let Some((began, wait)) = held {
                let _ = began.send(());
                // Ends with an error, when the sender drops.
                let _ = wait.recv();
            }
            Ok(())
        });
        (place, hold)
    }
}

impl LinePlace for HookedPlace {
    fn publish(&self, publication: &Publication) -> io::Result<()> {
        (self.before_write)()?;
        self.writer.publish(publication)
    }

    fn withdraw(&self) -> io::Result<()> {
        self.writer.withdraw()
    }
}

type HeldWrite = (oneshot::Sender<()>, mpsc::Receiver<()>);

#[derive(Clone, Default)]
pub(crate) struct WriteHold(Arc<Mutex<Option<HeldWrite>>>);

impl WriteHold {
    /// Holds the next write until the sender drops. The receiver fires once it has begun.
    pub(crate) fn next_write(&self) -> (mpsc::Sender<()>, oneshot::Receiver<()>) {
        let (go, wait) = mpsc::channel();
        let (began, has_begun) = oneshot::channel();
        *self.0.lock().unwrap() = Some((began, wait));
        (go, has_begun)
    }
}

/// [`start`], and the place: the publisher holds it, and so does each change of it under way.
pub(crate) fn start_watched<R: Routing + 'static, P: LinePlace>(
    publisher: StatusPublisher,
    host: Host<R>,
    place: P,
) -> (RunningPublisher, Weak<P>) {
    let (stop, stopped) = oneshot::channel();
    let place = Arc::new(place);
    let watched = Arc::downgrade(&place);
    let task = tokio::spawn(publish_until(stopped, publisher, host, place));
    (RunningPublisher { stop, task }, watched)
}

impl StatusPublisher {
    /// What is in the place once the publisher has taken in all that has happened so far.
    ///
    /// On one thread, a yield lets every task that was woken run, and the publisher, once woken, begins its next round
    /// before it waits again. So between that and its end, there is a round under way.
    pub(crate) async fn settled(&self) -> Option<Publication> {
        let flavor = tokio::runtime::Handle::current().runtime_flavor();
        assert_eq!(flavor, tokio::runtime::RuntimeFlavor::CurrentThread);
        tokio::task::yield_now().await;
        let mut books = self.0.subscribe();
        let at_rest = books.wait_for(|books| books.being_made.is_none() && !books.asked);
        let in_place = at_rest.await.expect("`self` is a sender").in_place.clone();
        in_place
    }

    /// What is in the place once that is something else than `old`.
    pub(crate) async fn other_than(&self, old: Option<&Publication>) -> Option<Publication> {
        let mut books = self.0.subscribe();
        let other = books.wait_for(|books| books.in_place.as_ref() != old);
        let in_place = other.await.expect("`self` is a sender").in_place.clone();
        in_place
    }

    pub(crate) fn being_made(&self) -> Option<Edition> {
        self.0.borrow().being_made.clone()
    }
}

impl RunningPublisher {
    pub(crate) fn has_ended(&self) -> bool {
        self.task.is_finished()
    }

    pub(crate) async fn ended(&mut self) {
        let _ = (&mut self.task).await;
    }
}

/// The system takes no byte of the new line, and lets the old one go.
#[cfg(target_os = "macos")]
mod full_disk {
    use std::process::Command;

    use super::*;
    use crate::public_status::public_status_tests::{connected, StatusPlace};

    const CHILD_ENV: &str = "HOLE_STATUS_PUBLISHER_TEST_FULL_DISK";

    /// Child-side entry, dispatched from `lib.rs`'s test `main`: a limit on the size of a file is the whole process's.
    pub(crate) fn maybe_run() {
        if std::env::var_os(CHILD_ENV).is_none() {
            return;
        }
        let place = StatusPlace::new("full-disk");
        let old = connected();
        place.writer().publish(&old).expect("publish");
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: the signal is only ignored, so a write over the limit fails instead, and `none` is live for the call.
        unsafe {
            assert_ne!(libc::signal(libc::SIGXFSZ, libc::SIG_IGN), libc::SIG_ERR);
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &none), 0);
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");
        assert!(
            place.writer().publish(&connected()).is_err(),
            "precondition: the write fails"
        );
        let writer = Arc::new(place.writer());
        let left = runtime.block_on(put(&writer, Some(old), connected()));
        assert_eq!((left, place.reader().read(), place.text()), (None, None, None));
        std::process::exit(0);
    }

    #[skuld::test]
    fn a_full_disk_leaves_no_old_state() {
        #[allow(clippy::disallowed_methods)] // this test binary, not an OS tool
        let child = Command::new(std::env::current_exe().expect("this test binary"))
            .env(CHILD_ENV, "1")
            .output()
            .expect("run the writer");
        assert!(
            child.status.success(),
            "{}: {}",
            child.status,
            String::from_utf8_lossy(&child.stderr)
        );
    }
}
#[cfg(target_os = "macos")]
pub(crate) use full_disk::maybe_run;
