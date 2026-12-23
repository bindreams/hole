use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
use windows::Win32::Security::{TOKEN_ACCESS_MASK, TOKEN_QUERY};
use windows::Win32::Storage::FileSystem::WRITE_DAC;
use windows::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, WaitForSingleObject, INFINITE, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};

use super::{
    end_listed, image_files, not_running_or_exiting, open, processes_running_image, service_unless_exited,
    unless_exiting, EndFailure, EndProcessesError, EndReport, Found, LeftoverFailure, NamedService, ProcessFailure,
    ServiceSid, EXIT_LIMIT, HOLD_ACCESS, IMAGE_QUERY_ACCESS, SERVICE_NAME,
};
use crate::disable_record::{ProcessListEntry, Stamp};
use crate::service_scm::call_error::{ScmCall, ScmCallError};
use crate::service_scm::hold::Reading;
use crate::service_scm::{Observed, ReportedPid};
use crate::test_support::dacl::{set_object_dacl, HELD_BUT_NOT_ASKED};
use crate::test_support::log_capture::VecWriter;
use crate::test_support::reap_child::EchoChild;

/// A copy of this test binary at `folder/hole.exe`, for echo children to run.
pub(crate) fn hole_exe(folder: &Path) -> PathBuf {
    std::fs::create_dir_all(folder).unwrap();
    let image = folder.join("hole.exe");
    std::fs::copy(std::env::current_exe().expect("current_exe"), &image).unwrap();
    image
}

/// The system process list, without the processes of other tests and of the machine: only those in `pids`, in that
/// order.
pub(crate) fn listing_of(pids: &[u32]) -> io::Result<Vec<ProcessListEntry>> {
    let mut listed = Stamp::listed_processes()?;
    listed.retain(|process| pids.contains(&process.pid));
    listed.sort_by_key(|process| pids.iter().position(|pid| *pid == process.pid));
    Ok(listed)
}

/// The service manager's answer for a service in state `observed`, naming process `pid`.
fn service_reading(observed: Observed, pid: u32) -> io::Result<Reading> {
    Ok(Reading { observed, pid })
}

/// The service manager's answer for a service that has no process.
pub(crate) fn no_service_process() -> io::Result<Reading> {
    service_reading(Observed::Stopped, 0)
}

/// A pass over `image` and its leftovers, of the processes `list` lists.
fn pass(
    image: &Path,
    limit: Duration,
    list: impl FnMut() -> io::Result<Vec<ProcessListEntry>>,
) -> Result<EndReport, EndProcessesError> {
    let (files, failures) = image_files(image).expect("open the image");
    end_listed(&files, &ServiceSid::of(SERVICE_NAME), failures, limit, list)
}

/// [`pass`] over the processes `pids`, and its log.
fn logged_pass(image: &Path, pids: &[u32]) -> (Result<EndReport, EndProcessesError>, String) {
    logged_pass_until(image, EXIT_LIMIT, pids)
}

/// [`logged_pass`] with `limit`.
fn logged_pass_until(image: &Path, limit: Duration, pids: &[u32]) -> (Result<EndReport, EndProcessesError>, String) {
    let mut got = None;
    let log = garter::tracing_test::captured(|| got = Some(pass(image, limit, || listing_of(pids))));
    (got.expect("it ran"), log)
}

/// `log` has one line for a token that cannot be read, and it names process `pid`.
#[track_caller]
fn assert_one_unread_token(log: &str, pid: u32) {
    let unread: Vec<_> = log.lines().filter(|line| line.contains("OpenProcessToken")).collect();
    let pid = format!("pid={pid}");
    assert!(
        matches!(unread[..], [line] if line.contains("INFO") && line.contains(&pid)),
        "no one line with {pid} in: {log}"
    );
}

/// The failures `got` reports, by the id of the process, if it is one's, and by kind.
fn failed(got: &Result<EndReport, EndProcessesError>) -> Vec<(Option<u32>, &'static str)> {
    let Err(EndProcessesError::Unfinished { failures, .. }) = got else {
        panic!("the pass reported no failure: {got:?}");
    };
    failures
        .iter()
        .map(|failure| match failure {
            EndFailure::Process { pid, failure } => {
                let kind = match failure {
                    ProcessFailure::Ask(_) => "ask",
                    ProcessFailure::AskStart(_) => "ask when started",
                    ProcessFailure::AskService(_) => "ask if the service's",
                    ProcessFailure::AskExiting(_) => "ask if exiting",
                    ProcessFailure::End(_) => "end",
                    ProcessFailure::Wait(_) => "wait",
                    ProcessFailure::StillRunning => "still running",
                    ProcessFailure::FirstListedAfterLimit => "first listed after the limit",
                };
                (Some(*pid), kind)
            }
            EndFailure::Leftover(_) => (None, "leftover"),
            EndFailure::List(_) => (None, "list"),
            EndFailure::NotSettled => (None, "not settled"),
        })
        .collect()
}

/// A process may start another between the list it is in and its end. The next list is read once it has exited, so it
/// names every process it started.
#[skuld::test]
fn a_process_started_after_the_list_was_read_is_ended_too() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut first = EchoChild::spawn_from(&image);
    let mut later = None;

    let got = pass(&image, EXIT_LIMIT, || match &later {
        None => {
            let listed = listing_of(&[first.pid()])?;
            later = Some(EchoChild::spawn_from(&image));
            Ok(listed)
        }
        Some(later) => {
            assert!(first.is_signalled(), "listed again before the first process had exited");
            listing_of(&[first.pid(), later.pid()])
        }
    });

    let mut later = later.expect("no list was read");
    assert!(!later.release_and_wait().success(), "the later process was not ended");
    assert!(!first.release_and_wait().success(), "the first process was not ended");
    assert!(matches!(got, Ok(EndReport { exited: 2, .. })), "{got:?}");
}

// The list cannot be read ---------------------------------------------------------------------------------------------

#[skuld::test]
fn a_first_list_that_cannot_be_read_fails_the_pass() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());

    let got = pass(&image, EXIT_LIMIT, || Err(io::Error::other("refused")));

    assert_eq!(failed(&got), [(None, "list")]);
}

#[skuld::test]
fn a_later_list_that_cannot_be_read_fails_the_pass_with_the_processes_of_the_first_one_ended() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut running = EchoChild::spawn_from(&image);
    let mut lists = vec![Err(io::Error::other("refused")), listing_of(&[running.pid()])];

    let got = pass(&image, EXIT_LIMIT, || {
        lists.pop().expect("a list read after one that could not be")
    });

    assert!(!running.release_and_wait().success(), "it was not ended: {got:?}");
    assert_eq!(failed(&got), [(None, "list")]);
    let Err(EndProcessesError::Unfinished { report, .. }) = got else {
        unreachable!("`failed` took it for one");
    };
    assert_eq!(report.exited, 1);
}

// Exiting processes ---------------------------------------------------------------------------------------------------

/// A namesake that was exiting already is waited for, as it may have run the image, and is not counted: it never said so.
/// Its exit is held until the pass has looked at it and ended the process after it.
#[skuld::test]
fn a_namesake_that_finishes_exiting_is_not_counted() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut namesake = EchoChild::spawn_from(&hole_exe(&dir.path().join("elsewhere")));
    let mut running = EchoChild::spawn_from(&image);
    let hold = namesake.terminate_and_hold_exit();
    let pids = [namesake.pid(), running.pid()];
    let ended = open(pids[1], PROCESS_SYNCHRONIZE).expect("open the process that runs the image");

    let got = std::thread::scope(|scope| {
        scope.spawn(move || {
            // SAFETY: `ended` is a live handle with the right to wait for it.
            let waited = unsafe { WaitForSingleObject(HANDLE(ended.as_raw_handle()), INFINITE) };
            drop(hold);
            assert_eq!(waited, WAIT_OBJECT_0);
        });
        let got = pass(&image, EXIT_LIMIT, || listing_of(&pids));
        // Ends the wait whatever the pass did.
        running.release_and_wait();
        got
    });

    assert!(!namesake.release_and_wait().success());
    assert_eq!(
        got.expect("the pass"),
        EndReport {
            exited: 1,
            services_left: vec![],
        }
    );
}

/// A process whose token is the service's is named, whether or not its exit has begun, whether or not it can be asked which
/// file it runs, and whether or not it says that it runs the image, which it stops saying partway through its exit.
/// `Everyone` stands for the service's SID.
#[skuld::test]
fn a_process_of_the_service_is_named_and_neither_ended_nor_waited_for() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let other = hole_exe(&dir.path().join("elsewhere"));
    for (runs, can_be_asked) in [(&image, true), (&image, false), (&other, true)] {
        let mut running = EchoChild::spawn_from(runs);
        let mut exiting = EchoChild::spawn_from(runs);
        let hold = exiting.terminate_and_hold_exit();
        if !can_be_asked {
            set_object_dacl(&running, HELD_BUT_NOT_ASKED);
            set_object_dacl(&exiting, HELD_BUT_NOT_ASKED);
        }
        let pids = [running.pid(), exiting.pid()];

        let got = util::dir::testing::as_unprivileged_thread(|| {
            let (files, failures) = image_files(&image).expect("open the image");
            for pid in pids {
                let asked = super::runs_any(pid, &files).ok();
                assert_eq!(asked, can_be_asked.then_some(runs == &image), "precondition");
            }
            end_listed(&files, &ServiceSid::everyone(), failures, Duration::ZERO, || {
                listing_of(&pids)
            })
        });

        assert!(!exiting.is_signalled(), "the child exited while held: {got:?}");
        drop(hold);
        exiting.release_and_wait();
        assert!(running.release_and_wait().success(), "it was ended: {got:?}");
        assert_eq!(
            got.expect("the pass"),
            EndReport {
                exited: 0,
                services_left: pids.to_vec(),
            },
            "{}, {can_be_asked}",
            runs.display()
        );
    }
}

/// A process of the service that has exited is not named as one left: nothing of it runs. Its token can still be read
/// while someone holds a handle to it, as the test does.
#[skuld::test]
fn a_process_of_the_service_that_has_exited_is_not_named() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut exited = EchoChild::spawn_from(&image);
    let held = open(exited.pid(), HOLD_ACCESS).expect("open the child");
    let listed = listing_of(&[exited.pid()]).expect("list");
    assert_eq!(listed.len(), 1, "precondition: the child is listed");
    exited.release_and_wait();
    assert!(
        ServiceSid::everyone().is_in_token_of(&held).expect("read the token"),
        "precondition: the token still says that it is the service's"
    );
    let (files, failures) = image_files(&image).expect("open the image");

    let got = end_listed(&files, &ServiceSid::everyone(), failures, Duration::ZERO, || {
        Ok(listed.clone())
    });

    assert_eq!(got.expect("the pass"), EndReport::default());
}

/// A process of the service that cannot be asked whether it has exited is still named, and why it cannot is a warning.
#[skuld::test]
fn a_process_of_the_service_that_cannot_be_asked_whether_it_has_exited_is_named() {
    let mut child = EchoChild::spawn();
    let pid = child.pid();
    let not_waitable = open(pid, PROCESS_QUERY_LIMITED_INFORMATION).expect("open the child");
    let mut got = None;

    let log = garter::tracing_test::captured(|| got = Some(service_unless_exited(pid, &not_waitable)));

    assert!(child.release_and_wait().success());
    assert!(matches!(got, Some(Found::Service)), "not named");
    let denied = io::Error::from_raw_os_error(5).to_string();
    for part in [
        "WARN",
        "whether the process of the service has exited",
        &format!("pid={pid}"),
        &denied,
    ] {
        assert!(log.contains(part), "no {part:?} in: {log}");
    }
}

/// A process that runs the image and whose token cannot be read may be the service's. It is reported for that, in the
/// failure alone, and not ended.
#[skuld::test]
fn a_process_whose_token_cannot_be_read_is_reported_for_its_token_once() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut running = EchoChild::spawn_from(&image);
    let token = token_of(&running, TOKEN_ACCESS_MASK(WRITE_DAC.0)).expect("open the token");
    set_object_dacl(&token, NO_ACCESS);
    let pid = running.pid();

    let (got, log) = util::dir::testing::as_unprivileged_thread(|| {
        assert!(
            token_of(&running, TOKEN_QUERY).is_err(),
            "precondition: the token refuses to be read"
        );
        logged_pass(&image, &[pid])
    });

    assert!(running.release_and_wait().success(), "it was ended: {got:?}");
    assert_eq!(failed(&got), [(Some(pid), "ask if the service's")]);
    let denied = io::Error::from_raw_os_error(5);
    assert_eq!(
        got.expect_err("`failed` took it for one").to_string(),
        format!("process {pid} could not be asked whether it is the service's: OpenProcessToken failed: {denied}")
    );
    assert!(!log.contains("OpenProcessToken"), "the failure is logged twice: {log}");
}

/// A program that only shares the name is neither reported nor logged for a token that cannot be read: it says that it
/// runs another file.
#[skuld::test]
fn a_namesake_whose_token_cannot_be_read_is_left_alone_and_not_reported() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut namesake = EchoChild::spawn_from(&hole_exe(&dir.path().join("elsewhere")));
    let token = token_of(&namesake, TOKEN_ACCESS_MASK(WRITE_DAC.0)).expect("open the token");
    set_object_dacl(&token, NO_ACCESS);
    let pid = namesake.pid();

    let (got, log) = util::dir::testing::as_unprivileged_thread(|| {
        assert!(
            token_of(&namesake, TOKEN_QUERY).is_err(),
            "precondition: the token refuses to be read"
        );
        logged_pass(&image, &[pid])
    });

    assert!(namesake.release_and_wait().success(), "it was ended: {got:?}");
    assert_eq!(got.expect("the pass"), EndReport::default());
    assert!(!log.contains("OpenProcessToken"), "{log}");
}

/// An exiting process whose token cannot be read may be the service's, whichever file it says it runs: why the token cannot
/// be read is logged, once.
#[skuld::test]
fn an_exiting_process_whose_token_cannot_be_read_is_logged_once() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let other = hole_exe(&dir.path().join("elsewhere"));
    for runs in [&other, &image] {
        let mut exiting = EchoChild::spawn_from(runs);
        let token = token_of(&exiting, TOKEN_ACCESS_MASK(WRITE_DAC.0)).expect("open the token");
        set_object_dacl(&token, NO_ACCESS);
        let hold = exiting.terminate_and_hold_exit();
        let pid = exiting.pid();

        let (got, log) = util::dir::testing::as_unprivileged_thread(|| {
            assert!(
                token_of(&exiting, TOKEN_QUERY).is_err(),
                "precondition: the token refuses to be read"
            );
            let (files, _) = image_files(&image).expect("open the image");
            assert_eq!(
                super::runs_any(pid, &files).expect("ask the exiting process"),
                runs == &image,
                "precondition"
            );
            logged_pass_until(&image, Duration::ZERO, &[pid])
        });

        assert!(!exiting.is_signalled(), "the child exited while held: {got:?}");
        drop(hold);
        exiting.release_and_wait();
        assert_eq!(failed(&got), [(Some(pid), "still running")], "{}", runs.display());
        assert_one_unread_token(&log, pid);
    }
}

/// A process that does not finish exiting is reported when the limit passes, and the pass returns. That holds for one
/// that runs the image, and for one that does not: a process that is exiting may no longer say which file it ran.
#[skuld::test]
fn a_process_that_does_not_finish_exiting_is_reported_when_the_limit_passes() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let other = hole_exe(&dir.path().join("elsewhere"));
    for runs in [&image, &other] {
        let mut exiting = EchoChild::spawn_from(runs);
        let hold = exiting.terminate_and_hold_exit();
        assert!(!exiting.is_signalled(), "precondition: the child has not exited yet");
        let pid = exiting.pid();

        let got = pass(&image, Duration::ZERO, || listing_of(&[pid]));

        assert!(!exiting.is_signalled(), "the child exited while held: {got:?}");
        assert_eq!(failed(&got), [(Some(pid), "still running")], "{}", runs.display());
        drop(hold);
        exiting.release_and_wait();
    }
}

/// A wait that runs out does not end the pass: one more list is read, and an exiting process new in it is reported. That
/// holds for one that runs the image, and for one that does not, as before the limit.
#[skuld::test]
fn a_process_first_listed_after_a_wait_ran_out_is_reported_too() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let other = hole_exe(&dir.path().join("elsewhere"));
    for later_runs in [&image, &other] {
        let mut children = [EchoChild::spawn_from(&image), EchoChild::spawn_from(later_runs)];
        let holds = children.each_mut().map(EchoChild::terminate_and_hold_exit);
        let [first, later] = children.each_ref().map(EchoChild::pid);
        let mut lists = vec![vec![first, later], vec![first]];

        let got = pass(&image, Duration::ZERO, || {
            listing_of(&lists.pop().expect("a list read after the last one stated"))
        });

        assert_eq!(
            failed(&got),
            [
                (Some(first), "still running"),
                (Some(later), "still running"),
                (None, "not settled")
            ],
            "{}",
            later_runs.display()
        );
        drop(holds);
        // The later child first: a child holds the control sockets of those spawned before it.
        for child in children.iter_mut().rev() {
            child.release_and_wait();
        }
    }
}

/// A process listed only once the limit has passed is named and left running, and no list is read after that one.
#[skuld::test]
fn a_process_first_listed_after_the_limit_is_reported_and_not_ended() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut namesake = EchoChild::spawn_from(&hole_exe(&dir.path().join("elsewhere")));
    let mut later = EchoChild::spawn_from(&image);
    let pids = [namesake.pid(), later.pid()];
    let mut lists = vec![pids.to_vec(), vec![pids[0]]];

    let got = pass(&image, Duration::ZERO, || {
        listing_of(&lists.pop().expect("a list read after the last one stated"))
    });

    assert!(later.release_and_wait().success(), "it was ended: {got:?}");
    assert!(namesake.release_and_wait().success(), "{got:?}");
    assert_eq!(
        failed(&got),
        [(Some(pids[1]), "first listed after the limit"), (None, "not settled")]
    );
}

/// A program that only shares the name is not reported, but the list still showed something new.
#[skuld::test]
fn a_namesake_first_listed_after_the_limit_fails_the_pass_and_is_not_named() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let elsewhere = hole_exe(&dir.path().join("elsewhere"));
    let mut namesakes = [EchoChild::spawn_from(&elsewhere), EchoChild::spawn_from(&elsewhere)];
    let [first, later] = namesakes.each_ref().map(EchoChild::pid);
    let mut lists = vec![vec![first, later], vec![first]];

    let got = pass(&image, Duration::ZERO, || {
        listing_of(&lists.pop().expect("a list read after the last one stated"))
    });

    // The later child first: a child holds the control sockets of those spawned before it.
    for child in namesakes.iter_mut().rev() {
        assert!(child.release_and_wait().success(), "a namesake was ended: {got:?}");
    }
    assert_eq!(failed(&got), [(None, "not settled")]);
}

/// The token of `process`, opened with `access`.
fn token_of(process: &impl AsRawHandle, access: TOKEN_ACCESS_MASK) -> windows::core::Result<OwnedHandle> {
    let mut token = HANDLE::default();
    // SAFETY: `process` is a live handle, and `token` is an out-parameter.
    unsafe { OpenProcessToken(HANDLE(process.as_raw_handle()), access, &mut token) }?;
    // SAFETY: `OpenProcessToken` returned a new handle this value now owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(token.0) })
}

/// Runs `action` at the first event that says an SCM call failed.
struct AtFailedCall<F>(Mutex<Option<F>>);

impl<S: tracing::Subscriber, F: FnOnce() + Send + 'static> tracing_subscriber::Layer<S> for AtFailedCall<F> {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if event.metadata().target() != "hole_bridge::service_scm::call_error" {
            return;
        }
        if let Some(action) = self.0.lock().unwrap().take() {
            action();
        }
    }
}

/// A process whose exit had begun when the last list was read, and is over when the pass looks at it, is not reported.
/// The exit is held until the pass has asked that process and is at the next one, which it can ask neither for its file
/// nor for its token; it logs the second.
#[skuld::test]
fn a_process_that_exits_while_the_last_list_is_handled_is_not_reported() {
    use tracing_subscriber::layer::SubscriberExt as _;

    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut namesake = EchoChild::spawn_from(&hole_exe(&dir.path().join("elsewhere")));
    let mut unreadable = EchoChild::spawn_from(&image);
    let token = token_of(&unreadable, TOKEN_ACCESS_MASK(WRITE_DAC.0)).expect("open the token");
    set_object_dacl(&token, NO_ACCESS);
    set_object_dacl(&unreadable, HELD_BUT_NOT_ASKED);
    let mut exiting = EchoChild::spawn_from(&image);
    let hold = exiting.terminate_and_hold_exit();
    let pids = [&namesake, &exiting, &unreadable].map(EchoChild::pid);
    let mut lists = vec![vec![pids[1], pids[2]], vec![pids[0]]];
    let exited = Arc::new(Mutex::new(None));
    let finish_exit = {
        let exited = Arc::clone(&exited);
        move || {
            drop(hold);
            exited.lock().unwrap().replace(exiting.release_and_wait());
        }
    };

    let got = util::dir::testing::as_unprivileged_thread(|| {
        assert!(
            token_of(&unreadable, TOKEN_QUERY).is_err(),
            "precondition: the token refuses to be read"
        );
        let (files, _) = image_files(&image).expect("open the image");
        assert!(
            super::runs_any(pids[1], &files).expect("ask the exiting process"),
            "precondition: the exiting process still says that it runs the image"
        );
        let _guard = garter::tracing_test::set_default_in_current_thread(
            tracing_subscriber::registry().with(AtFailedCall(Mutex::new(Some(finish_exit)))),
        );
        pass(&image, Duration::ZERO, || {
            listing_of(&lists.pop().expect("a list read after the last one stated"))
        })
    });

    let exited = exited.lock().unwrap().take().expect("the pass logged no failed call");
    assert!(!exited.success(), "it ended by itself");
    assert!(unreadable.release_and_wait().success(), "it was ended: {got:?}");
    assert!(namesake.release_and_wait().success(), "{got:?}");
    assert_eq!(failed(&got), [(Some(pids[2]), "ask"), (None, "not settled")]);
}

/// A list with nothing new settles the pass, however late it is read.
#[skuld::test]
fn a_list_read_after_the_limit_that_shows_nothing_new_is_no_failure() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut namesake = EchoChild::spawn_from(&hole_exe(&dir.path().join("elsewhere")));
    let pid = namesake.pid();
    let mut lists = vec![vec![pid], vec![pid]];

    let got = pass(&image, Duration::ZERO, || {
        listing_of(&lists.pop().expect("a list read after the last one stated"))
    });

    assert!(namesake.release_and_wait().success(), "{got:?}");
    assert!(lists.is_empty(), "a list was not read");
    assert_eq!(got.expect("the pass"), EndReport::default());
}

/// The processes of the first list are ended even if the limit has passed by then.
#[skuld::test]
fn the_processes_of_the_first_list_are_ended_whatever_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut running = EchoChild::spawn_from(&image);
    let pid = running.pid();

    let got = pass(&image, Duration::ZERO, || listing_of(&[pid]));

    assert!(!running.release_and_wait().success(), "it was not ended: {got:?}");
    // Nothing waits for its exit, so it may or may not be over when it is looked at.
    match &got {
        Ok(report) => assert_eq!(report.exited, 1),
        Err(_) => assert_eq!(failed(&got), [(Some(pid), "still running")]),
    }
}

/// The system gives the id of a process that has exited to another one, which the pass must not take for it.
#[skuld::test]
fn a_process_that_was_given_a_listed_id_later_is_not_ended() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut running = EchoChild::spawn_from(&image);
    let pid = running.pid();

    let got = pass(&image, EXIT_LIMIT, || {
        let mut listed = listing_of(&[pid])?;
        listed[0].created -= 1;
        Ok(listed)
    });

    assert!(running.release_and_wait().success(), "{got:?}");
    assert_eq!(got.expect("the listed process is gone"), EndReport::default());
}

// A process's access list binds only a caller without privileges: an elevated runner's debug privilege opens the
// process whatever the list says.

/// No access for anyone but the owner's own `READ_CONTROL | WRITE_DAC`.
const NO_ACCESS: &str = "D:";
/// [`HELD_BUT_NOT_ASKED`] and `PROCESS_QUERY_INFORMATION`: everything but the right to end it.
const ASKED_BUT_NOT_ENDED: &str = "D:(A;;0x101400;;;WD)";

/// A process that cannot be opened, asked or ended is reported once the others are ended. One whose token cannot be read
/// either is reported for the first refusal, and the second is in the log.
#[skuld::test]
fn a_process_that_cannot_be_opened_asked_or_ended_is_reported_and_the_others_are_ended() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut refusing = [NO_ACCESS, HELD_BUT_NOT_ASKED, ASKED_BUT_NOT_ENDED, HELD_BUT_NOT_ASKED].map(|dacl| {
        let child = EchoChild::spawn_from(&image);
        set_object_dacl(&child, dacl);
        child
    });
    let token = token_of(&refusing[3], TOKEN_ACCESS_MASK(WRITE_DAC.0)).expect("open the token");
    set_object_dacl(&token, NO_ACCESS);
    let mut running = EchoChild::spawn_from(&image);
    let refused = refusing.each_ref().map(EchoChild::pid);
    let pids = [&refused[..], &[running.pid()]].concat();

    let (got, log) = util::dir::testing::as_unprivileged_thread(|| {
        for (pid, access) in
            refused
                .into_iter()
                .zip([HOLD_ACCESS, IMAGE_QUERY_ACCESS, PROCESS_TERMINATE, IMAGE_QUERY_ACCESS])
        {
            // SAFETY: plain FFI call.
            let opened = unsafe { OpenProcess(access, false, pid) };
            assert!(opened.is_err(), "precondition: process {pid} refuses {access:?}");
        }
        assert!(
            token_of(&refusing[3], TOKEN_QUERY).is_err(),
            "precondition: the token refuses to be read"
        );
        logged_pass(&image, &pids)
    });

    assert!(
        !running.release_and_wait().success(),
        "the other was not ended: {got:?}"
    );
    // The later child first: a child holds the control sockets of those spawned before it.
    for child in refusing.iter_mut().rev() {
        let status = child.release_and_wait();
        assert!(status.success(), "a refusing process was ended: {status}, {got:?}");
    }
    let mut reported = failed(&got);
    reported.sort_by_key(|(pid, _)| refused.iter().position(|refused| Some(*refused) == *pid));
    assert_eq!(
        reported,
        [
            (Some(refused[0]), "ask"),
            (Some(refused[1]), "ask"),
            (Some(refused[2]), "end"),
            (Some(refused[3]), "ask")
        ]
    );
    assert_one_unread_token(&log, refused[3]);
    let Err(EndProcessesError::Unfinished { report, .. }) = got else {
        unreachable!("`failed` took it for one");
    };
    assert_eq!(
        report,
        EndReport {
            exited: 1,
            services_left: vec![],
        }
    );
}

/// A process that has exited cannot be opened, and is no failure: its id is no process's, or that of another process,
/// which refuses the open.
#[skuld::test]
fn a_listed_process_that_has_exited_is_no_failure() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut refusing = EchoChild::spawn_from(&image);
    set_object_dacl(&refusing, NO_ACCESS);
    let mut given_to_another = listing_of(&[refusing.pid()]).expect("list").remove(0);
    given_to_another.created -= 1;
    // Ids are multiples of 4, so this one is never any process's.
    let no_process_s = ProcessListEntry {
        pid: 1,
        ..given_to_another.clone()
    };
    let listed = [given_to_another, no_process_s];

    let got = util::dir::testing::as_unprivileged_thread(|| {
        for process in &listed {
            assert!(
                open(process.pid, HOLD_ACCESS).is_err(),
                "precondition: {} cannot be opened",
                process.pid
            );
        }
        pass(&image, EXIT_LIMIT, || Ok(listed.to_vec()))
    });

    assert!(refusing.release_and_wait().success(), "{got:?}");
    assert_eq!(got.expect("an exited process failed the pass"), EndReport::default());
}

/// A failure stands when the check that would have explained it fails too, and that second failure is in the log.
#[skuld::test]
fn a_failure_whose_process_cannot_be_asked_whether_it_is_exiting_stands_and_the_second_one_is_logged() {
    let mut child = EchoChild::spawn();
    let pid = child.pid();
    let only_waitable = open(pid, PROCESS_SYNCHRONIZE).expect("open the child");
    let log = VecWriter::new();
    let guard = garter::tracing_test::set_default_in_current_thread(
        tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_ansi(false)
            .finish(),
    );

    let got = unless_exiting(pid, only_waitable, true, ProcessFailure::StillRunning);

    drop(guard);
    assert!(child.release_and_wait().success());
    assert!(
        matches!(got, Err(ProcessFailure::StillRunning)),
        "not the failure given"
    );
    let log = log.snapshot_string();
    let denied = io::Error::from_raw_os_error(5).to_string();
    for part in ["INFO", "whether the process is exiting", &format!("pid={pid}"), &denied] {
        assert!(log.contains(part), "no {part:?} in: {log}");
    }
}

/// A process that says it runs none of the files may only have stopped saying so in its exit. If that cannot be told, it
/// is a failure, and not one to ask which file it runs. A token that cannot be read either is logged, once.
#[skuld::test]
fn a_process_that_cannot_be_asked_whether_it_is_exiting_is_not_taken_for_one_that_runs_none_of_the_files() {
    let mut child = EchoChild::spawn();
    let pid = child.pid();
    let only_waitable = open(pid, PROCESS_SYNCHRONIZE).expect("open the child");

    let mut got = None;
    let unread_token = ScmCallError {
        call: ScmCall::OpenProcessToken,
        code: 5,
    };

    let log = garter::tracing_test::captured(|| {
        got = Some(not_running_or_exiting(pid, only_waitable, Some(unread_token)));
    });

    assert!(child.release_and_wait().success());
    assert_one_unread_token(&log, pid);
    let got = got.expect("it ran");
    let denied = io::Error::from_raw_os_error(5);
    assert_eq!(
        got.err().expect("a failure").to_string(),
        format!("could not be asked whether it is exiting: {denied}")
    );
}

/// A leftover that cannot be opened is reported, and the processes running the image are ended.
#[skuld::test]
fn a_leftover_that_cannot_be_opened_is_reported_and_the_image_s_processes_are_ended() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut running = EchoChild::spawn_from(&image);
    let pid = running.pid();
    let leftover = dir.path().join("hole.exe.old-0.0.1");
    std::fs::write(&leftover, b"leftover").unwrap();
    let _exclusive = util::dir::testing::held_without_sharing(&leftover);

    let got = pass(&image, EXIT_LIMIT, || listing_of(&[pid]));

    assert!(!running.release_and_wait().success(), "{got:?}");
    let Err(EndProcessesError::Unfinished { failures, .. }) = &got else {
        panic!("the leftover was not reported: {got:?}");
    };
    match &failures[..] {
        [EndFailure::Leftover(LeftoverFailure::Open { file, error })] => {
            assert_eq!(file, "hole.exe.old-0.0.1");
            assert_eq!(util::error::raw_os_error(error), Some(32), "{error}");
        }
        other => panic!("{other:?}"),
    }
}

// Listing without ending ----------------------------------------------------------------------------------------------

/// The ids [`processes_running_image`] lists for `image` among the processes `pids`.
fn listed_pids(image: &Path, service: &ServiceSid, pids: &[u32]) -> io::Result<Vec<u32>> {
    let apps = processes_running_image(image, service, || listing_of(pids), no_service_process)?;
    Ok(apps.iter().map(|process| process.id().pid()).collect())
}

/// `Everyone` stands for the service's SID.
#[skuld::test]
fn a_process_of_the_service_is_not_listed() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut running = EchoChild::spawn_from(&image);
    let pids = [running.pid()];

    let as_an_app = listed_pids(&image, &ServiceSid::of(SERVICE_NAME), &pids).expect("list");
    let as_the_service = listed_pids(&image, &ServiceSid::everyone(), &pids).expect("list");

    assert_eq!(as_an_app, pids, "precondition");
    assert_eq!(as_the_service, [0u32; 0]);
    assert!(running.release_and_wait().success(), "it was ended");
}

/// An in-place update renames the running file aside and puts the new one in its place.
#[skuld::test]
fn a_process_running_a_replaced_image_is_listed() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut old = EchoChild::spawn_from(&image);
    std::fs::rename(&image, dir.path().join("hole.exe.old-0.0.1")).unwrap();
    hole_exe(dir.path());

    let got = listed_pids(&image, &ServiceSid::of(SERVICE_NAME), &[old.pid()]);

    assert_eq!(got.expect("list"), [old.pid()]);
    assert!(old.release_and_wait().success(), "it was ended");
}

/// An exiting process has not gone yet, and may no longer say which file it ran.
#[skuld::test]
fn an_exiting_namesake_is_listed() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let other = hole_exe(&dir.path().join("elsewhere"));
    for runs in [&image, &other] {
        let mut exiting = EchoChild::spawn_from(runs);
        let hold = exiting.terminate_and_hold_exit();

        let got = listed_pids(&image, &ServiceSid::of(SERVICE_NAME), &[exiting.pid()]);

        assert!(!exiting.is_signalled(), "the child exited while held: {got:?}");
        drop(hold);
        assert_eq!(got.expect("list"), [exiting.pid()], "{}", runs.display());
        exiting.release_and_wait();
    }
}

#[skuld::test]
fn a_running_process_that_refuses_to_be_asked_fails_the_listing() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let denied = io::Error::from_raw_os_error(5).to_string();
    for dacl in [NO_ACCESS, HELD_BUT_NOT_ASKED] {
        let mut answering = EchoChild::spawn_from(&image);
        let mut refusing = EchoChild::spawn_from(&image);
        set_object_dacl(&refusing, dacl);
        let pid = refusing.pid();
        let pids = [answering.pid(), pid];

        let got =
            util::dir::testing::as_unprivileged_thread(|| listed_pids(&image, &ServiceSid::of(SERVICE_NAME), &pids));

        // The later child first: a child holds the control sockets of those spawned before it.
        assert!(refusing.release_and_wait().success(), "it was ended: {got:?}");
        assert!(answering.release_and_wait().success(), "it was ended: {got:?}");
        let error = got
            .expect_err("a process that could not be asked was left out")
            .to_string();
        assert!(
            error.starts_with(&format!("process {pid} could not be asked which file it runs: "))
                && error.ends_with(&denied),
            "{dacl}: {error}"
        );
    }
}

#[skuld::test]
fn a_leftover_that_cannot_be_opened_fails_the_listing() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let leftover = dir.path().join("hole.exe.old-0.0.1");
    std::fs::write(&leftover, b"leftover").unwrap();
    let _exclusive = util::dir::testing::held_without_sharing(&leftover);

    let got = listed_pids(&image, &ServiceSid::of(SERVICE_NAME), &[]);

    let error = got.expect_err("a leftover that could not be told was passed over");
    assert!(error.to_string().contains("hole.exe.old-0.0.1"), "{error}");
}

#[skuld::test]
fn a_list_that_cannot_be_read_fails_the_listing() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());

    let got = processes_running_image(
        &image,
        &ServiceSid::of(SERVICE_NAME),
        || Err(io::Error::other("refused")),
        no_service_process,
    );

    assert_eq!(got.expect_err("no list was read").to_string(), "refused");
}

/// An update may put a new image in place, and an app may start from it, while the listing is under way.
#[skuld::test]
fn an_app_started_from_an_image_placed_during_the_listing_is_listed() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut old = EchoChild::spawn_from(&image);
    let mut new = None;

    let got = processes_running_image(
        &image,
        &ServiceSid::of(SERVICE_NAME),
        || {
            std::fs::rename(&image, dir.path().join("hole.exe.old-0.0.1")).unwrap();
            let started = new.insert(EchoChild::spawn_from(&hole_exe(dir.path())));
            listing_of(&[old.pid(), started.pid()])
        },
        no_service_process,
    );

    let mut new = new.expect("no list was read");
    let pids: Vec<u32> = got.expect("list").iter().map(|process| process.id().pid()).collect();
    assert_eq!(pids, [old.pid(), new.pid()]);
    // The later child first: a child holds the control sockets of those spawned before it.
    assert!(new.release_and_wait().success(), "it was ended");
    assert!(old.release_and_wait().success(), "it was ended");
}

/// The ids listed among the processes `pids`, none of which has the service's SID in its token, while the service
/// manager answers `reading`.
fn listed_without_the_sid(image: &Path, pids: &[u32], reading: io::Result<Reading>) -> io::Result<Vec<u32>> {
    let no_sid = ServiceSid::nothing_carries();
    let apps = processes_running_image(image, &no_sid, || listing_of(pids), || reading)?;
    Ok(apps.iter().map(|process| process.id().pid()).collect())
}

/// After an update from a release that never set the SID type, the service's token has no SID until its next start.
#[skuld::test]
fn a_service_without_its_sid_is_not_listed() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut app = EchoChild::spawn_from(&image);
    let mut service = EchoChild::spawn_from(&image);
    let pids = [app.pid(), service.pid()];

    let got = listed_without_the_sid(&image, &pids, service_reading(Observed::Running, service.pid()));

    assert_eq!(got.expect("list"), [app.pid()]);
    // The later child first: a child holds the control sockets of those spawned before it.
    assert!(service.release_and_wait().success(), "it was ended");
    assert!(app.release_and_wait().success(), "it was ended");
}

/// The service starts the update's child, which has its token. This process stands for the service.
#[skuld::test]
fn a_child_of_a_service_without_its_sid_is_not_listed() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut child = EchoChild::spawn_from(&image);
    let pids = [child.pid()];
    let this_process = service_reading(Observed::Running, std::process::id());

    let as_an_app = listed_without_the_sid(&image, &pids, no_service_process());
    let as_the_service_s = listed_without_the_sid(&image, &pids, this_process);

    assert_eq!(as_an_app.expect("list"), pids, "precondition");
    assert_eq!(as_the_service_s.expect("list"), [0u32; 0]);
    assert!(child.release_and_wait().success(), "it was ended");
}

/// While the service starts or stops, the id the service manager names may be another process's.
#[skuld::test]
fn a_process_that_may_be_the_service_s_fails_the_listing() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut running = EchoChild::spawn_from(&image);
    let pid = running.pid();
    for observed in [Observed::StartPending, Observed::StopPending] {
        for named in [pid, std::process::id()] {
            let got = listed_without_the_sid(&image, &[pid], service_reading(observed, named));

            let error = got.expect_err("a process that could not be told was listed or left out");
            let told = format!("process {pid} could not be asked whether it is the service's: ");
            assert!(error.to_string().starts_with(&told), "{observed:?}: {error}");
        }
    }
    assert!(running.release_and_wait().success(), "it was ended");
}

#[skuld::test]
fn a_service_that_cannot_be_asked_about_fails_the_listing() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());

    let got = listed_without_the_sid(&image, &[], Err(io::Error::other("refused")));

    assert_eq!(got.expect_err("the service was not asked about").to_string(), "refused");
}

#[skuld::test]
fn a_process_is_the_service_s_by_its_stamp_or_by_a_parent_no_younger_than_itself() {
    let stamp = |pid, created| Stamp { pid, created };
    let named = NamedService {
        process: stamp(10, 100),
        trust: ReportedPid::Valid,
    };
    for (process, parent, is_the_service_s) in [
        (stamp(10, 100), 1, true),
        // Another process that had the id before.
        (stamp(10, 99), 1, false),
        (stamp(20, 101), 10, true),
        (stamp(20, 101), 11, false),
        // A child of the one that had the id before.
        (stamp(20, 99), 10, false),
    ] {
        assert_eq!(
            named.is_or_started(process, parent),
            is_the_service_s,
            "{process:?} started by {parent}"
        );
    }
}
