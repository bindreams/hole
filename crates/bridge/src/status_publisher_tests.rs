//! What the tests of the whole ask of the publisher. They are in `ipc_tests/public_status_tests.rs`.

use super::*;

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
        let at_rest = books.wait_for(|books| books.being_made.is_none() && !books.asked && !books.differs);
        let in_place = at_rest.await.expect("`self` is a sender").in_place.clone();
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
        let mut failures = Failures::default();
        let writer = Arc::new(place.writer());
        let left = runtime.block_on(put(&writer, Some(old), connected(), Dispatch::none(), &mut failures));
        assert!(!failures.0.is_empty(), "precondition: the write fails");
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

#[skuld::test]
fn a_failure_is_logged_once_until_a_write_succeeds() {
    let mut failures = Failures::default();
    let mut log = |kind: io::ErrorKind| garter::tracing_test::captured(|| failures.log("not written", kind.into()));
    assert!(log(io::ErrorKind::PermissionDenied).contains("not written"));
    assert_eq!(log(io::ErrorKind::PermissionDenied), "");
    assert!(log(io::ErrorKind::StorageFull).contains("not written"));
    assert_eq!(log(io::ErrorKind::PermissionDenied), "");

    failures.forget();

    let again = garter::tracing_test::captured(|| {
        failures.log("not written", io::ErrorKind::PermissionDenied.into());
    });
    assert!(again.contains("not written"));
}
