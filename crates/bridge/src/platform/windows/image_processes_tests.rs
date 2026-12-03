use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
use windows::Win32::Security::{TOKEN_ACCESS_MASK, TOKEN_QUERY};
use windows::Win32::Storage::FileSystem::WRITE_DAC;
use windows::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, WaitForSingleObject, INFINITE, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};

use super::{
    end_if_running, end_listed, open, unless_exiting, EndFailure, EndProcessesError, EndReport, Found, ImageFiles,
    LeftoverFailure, ProcessFailure, ServiceSid, EXIT_LIMIT, HOLD_ACCESS, IMAGE_QUERY_ACCESS,
};
use crate::disable_record::{ProcessListEntry, Stamp};
use crate::test_support::dacl::{set_object_dacl, HELD_BUT_NOT_ASKED};
use crate::test_support::log_capture::VecWriter;
use crate::test_support::reap_child::EchoChild;

/// A copy of this test binary at `folder/hole.exe`, for echo children to run.
fn hole_exe(folder: &Path) -> PathBuf {
    std::fs::create_dir_all(folder).unwrap();
    let image = folder.join("hole.exe");
    std::fs::copy(std::env::current_exe().expect("current_exe"), &image).unwrap();
    image
}

/// The system process list, without the processes of other tests and of the machine: only those in `pids`, in that
/// order.
fn listing_of(pids: &[u32]) -> io::Result<Vec<ProcessListEntry>> {
    let mut listed = Stamp::listed_processes()?;
    listed.retain(|process| pids.contains(&process.pid));
    listed.sort_by_key(|process| pids.iter().position(|pid| *pid == process.pid));
    Ok(listed)
}

/// A pass over `image` and its leftovers, of the processes `list` lists.
fn pass(
    image: &Path,
    limit: Duration,
    list: impl FnMut() -> io::Result<Vec<ProcessListEntry>>,
) -> Result<EndReport, EndProcessesError> {
    let (files, failures) = ImageFiles::open(image).expect("open the image");
    end_listed(files, failures, limit, list)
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
                    ProcessFailure::AskExiting(_) => "ask if exiting",
                    ProcessFailure::End(_) => "end",
                    ProcessFailure::Wait(_) => "wait",
                    ProcessFailure::StillRunning => "still running",
                    ProcessFailure::FirstListedAfterLimit => "first listed after the limit",
                };
                (Some(*pid), kind)
            }
            EndFailure::Image(_) => (None, "image"),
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

// The image and its leftovers may change while the pass runs ----------------------------------------------------------

/// An update may swap the image between two lists, and the app restarts itself from the new one.
#[skuld::test]
fn a_process_of_an_image_swapped_in_between_two_lists_is_ended() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut before = EchoChild::spawn_from(&image);
    let mut after = None;
    let mut lists = 0;

    let got = pass(&image, EXIT_LIMIT, || {
        lists += 1;
        if lists == 2 {
            std::fs::rename(&image, dir.path().join("hole.exe.old-0.0.1")).unwrap();
            after = Some(EchoChild::spawn_from(&hole_exe(dir.path())));
        }
        let after = after.as_ref().map(EchoChild::pid);
        listing_of(&[&[before.pid()][..], after.as_slice()].concat())
    });

    let mut after = after.expect("no second list was read");
    assert!(
        !after.release_and_wait().success(),
        "the new image's was not ended: {got:?}"
    );
    assert!(
        !before.release_and_wait().success(),
        "the old image's was not ended: {got:?}"
    );
    assert_eq!(got.expect("the pass").exited, 2);
}

/// An image swapped in and renamed aside between two lists is a leftover by the second one. No file then has the image's
/// name, which is no failure.
#[skuld::test]
fn a_process_of_a_leftover_made_between_two_lists_is_ended_while_the_image_is_missing() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut first = EchoChild::spawn_from(&image);
    let mut later = None;
    let mut lists = 0;

    let got = pass(&image, EXIT_LIMIT, || {
        lists += 1;
        if lists == 2 {
            std::fs::rename(&image, dir.path().join("hole.exe.old-0.0.1")).unwrap();
            later = Some(EchoChild::spawn_from(&hole_exe(dir.path())));
            std::fs::rename(&image, dir.path().join("hole.exe.old-0.0.2")).unwrap();
        }
        let later = later.as_ref().map(EchoChild::pid);
        listing_of(&[&[first.pid()][..], later.as_slice()].concat())
    });

    let mut later = later.expect("no second list was read");
    assert!(
        !later.release_and_wait().success(),
        "the leftover's was not ended: {got:?}"
    );
    assert!(!first.release_and_wait().success(), "{got:?}");
    assert_eq!(got.expect("the pass").exited, 2);
}

/// A pass that starts between an update's two renames finds no image: the leftover's processes are ended, and so are
/// those of the image that is moved in then.
#[skuld::test]
fn a_pass_that_starts_while_the_image_is_missing_ends_the_processes_of_the_leftover_and_of_the_next_image() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut before = EchoChild::spawn_from(&image);
    std::fs::rename(&image, dir.path().join("hole.exe.old-0.0.1")).unwrap();
    let mut after = None;
    let mut lists = 0;

    let got = pass(&image, EXIT_LIMIT, || {
        lists += 1;
        if lists == 2 {
            after = Some(EchoChild::spawn_from(&hole_exe(dir.path())));
        }
        let after = after.as_ref().map(EchoChild::pid);
        listing_of(&[&[before.pid()][..], after.as_slice()].concat())
    });

    let mut after = after.expect("no second list was read");
    assert!(
        !after.release_and_wait().success(),
        "the image's was not ended: {got:?}"
    );
    assert!(
        !before.release_and_wait().success(),
        "the leftover's was not ended: {got:?}"
    );
    assert_eq!(got.expect("the pass").exited, 2);
}

/// An update that fails moves its new image out of the folder again, where no name leads to it: the file opened before
/// the list was read still tells its process.
#[skuld::test]
fn a_process_of_an_image_moved_out_of_the_folder_while_the_list_is_read_is_ended() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut running = EchoChild::spawn_from(&image);

    let got = pass(&image, EXIT_LIMIT, || {
        if image.exists() {
            std::fs::rename(&image, dir.path().join("staged.exe")).unwrap();
        }
        listing_of(&[running.pid()])
    });

    assert!(!running.release_and_wait().success(), "it was not ended: {got:?}");
    assert_eq!(got.expect("the pass").exited, 1);
}

/// A new image that cannot be opened is one failure, however often it is tried. The processes of the files opened before
/// it are ended, and so are those of a leftover made since.
#[skuld::test]
fn an_image_that_can_no_longer_be_opened_is_reported_once_and_the_processes_of_the_other_files_are_ended() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut first = EchoChild::spawn_from(&image);
    let mut namesake = EchoChild::spawn_from(&hole_exe(&dir.path().join("elsewhere")));
    let mut later = None;
    let mut held = None;
    // The second list shows a new process, so that the image is tried again.
    let mut new = vec![vec![], vec![namesake.pid()], vec![]];

    let got = util::dir::testing::as_unprivileged_thread(|| {
        pass(&image, EXIT_LIMIT, || {
            if held.is_none() {
                std::fs::rename(&image, dir.path().join("hole.exe.old-0.0.1")).unwrap();
                later = Some(EchoChild::spawn_from(&hole_exe(dir.path())));
                std::fs::rename(&image, dir.path().join("hole.exe.old-0.0.2")).unwrap();
                held = Some(util::dir::testing::held_without_sharing(&hole_exe(dir.path())));
            }
            let later = later.as_ref().map(EchoChild::pid);
            let new = new.pop().expect("a list read after the last one stated");
            listing_of(&[&[first.pid()][..], later.as_slice(), &new].concat())
        })
    });

    let mut later = later.expect("no list was read");
    assert!(
        !later.release_and_wait().success(),
        "the leftover's was not ended: {got:?}"
    );
    assert!(namesake.release_and_wait().success(), "{got:?}");
    assert!(
        !first.release_and_wait().success(),
        "the first image's was not ended: {got:?}"
    );
    assert!(new.is_empty(), "a list was not read");
    assert_eq!(failed(&got), [(None, "image")]);
    let Err(EndProcessesError::Unfinished { report, .. }) = got else {
        unreachable!("`failed` took it for one");
    };
    assert_eq!(report.exited, 2);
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

/// The service's process is left running only while it runs: once its exit has begun it is waited for like any other,
/// whether or not it can be asked which file it runs. `Everyone` stands for the service's SID.
#[skuld::test]
fn a_process_of_the_service_whose_exit_has_begun_is_not_left_but_waited_for() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let (files, _) = ImageFiles::open(&image).expect("open the image");
    let service = ServiceSid::everyone();
    for can_be_asked in [true, false] {
        let mut running = EchoChild::spawn_from(&image);
        let mut exiting = EchoChild::spawn_from(&image);
        let hold = exiting.terminate_and_hold_exit();
        if !can_be_asked {
            set_object_dacl(&running, HELD_BUT_NOT_ASKED);
            set_object_dacl(&exiting, HELD_BUT_NOT_ASKED);
        }
        let listed = listing_of(&[running.pid(), exiting.pid()]).expect("list");

        let found: Vec<String> = util::dir::testing::as_unprivileged_thread(|| {
            for process in &listed {
                let asked = super::runs_any(process.pid, &files.opened);
                assert!(
                    matches!((&asked, can_be_asked), (Ok(true), true) | (Err(_), false)),
                    "precondition: {asked:?}"
                );
            }
            let look = |process: &ProcessListEntry| end_if_running(process.stamp(), &files.opened, &service, false);
            listed.iter().map(look).map(shown).collect()
        });

        drop(hold);
        exiting.release_and_wait();
        assert!(running.release_and_wait().success(), "the running one was ended");
        assert_eq!(
            found,
            ["service", if can_be_asked { "exiting, ran it" } else { "exiting" }]
        );
    }
}

/// What [`end_if_running`] answered, in words.
fn shown(found: Result<Found, ProcessFailure>) -> String {
    match found {
        Ok(Found::NotRunning) => "not running".into(),
        Ok(Found::Service) => "service".into(),
        Ok(Found::Exiting { ran_image: true, .. }) => "exiting, ran it".into(),
        Ok(Found::Exiting { ran_image: false, .. }) => "exiting".into(),
        Err(failure) => failure.to_string(),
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
/// The exit is held until the pass has asked that process and is at the next one, whose token it cannot read; it logs
/// that.
#[skuld::test]
fn a_process_that_exits_while_the_last_list_is_handled_is_not_reported() {
    use tracing_subscriber::layer::SubscriberExt as _;

    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut namesake = EchoChild::spawn_from(&hole_exe(&dir.path().join("elsewhere")));
    let mut unreadable = EchoChild::spawn_from(&image);
    let token = token_of(&unreadable, TOKEN_ACCESS_MASK(WRITE_DAC.0)).expect("open the token");
    set_object_dacl(&token, NO_ACCESS);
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
        let (files, _) = ImageFiles::open(&image).expect("open the image");
        assert!(
            super::runs_any(pids[1], &files.opened).expect("ask the exiting process"),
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

/// A process that cannot be opened, asked or ended is reported once the others are ended.
#[skuld::test]
fn a_process_that_cannot_be_opened_asked_or_ended_is_reported_and_the_others_are_ended() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut refusing = [NO_ACCESS, HELD_BUT_NOT_ASKED, ASKED_BUT_NOT_ENDED].map(|dacl| {
        let child = EchoChild::spawn_from(&image);
        set_object_dacl(&child, dacl);
        child
    });
    let mut running = EchoChild::spawn_from(&image);
    let refused = refusing.each_ref().map(EchoChild::pid);
    let pids = [&refused[..], &[running.pid()]].concat();

    let got = util::dir::testing::as_unprivileged_thread(|| {
        for (pid, access) in refused
            .into_iter()
            .zip([HOLD_ACCESS, IMAGE_QUERY_ACCESS, PROCESS_TERMINATE])
        {
            // SAFETY: plain FFI call.
            let opened = unsafe { OpenProcess(access, false, pid) };
            assert!(opened.is_err(), "precondition: process {pid} refuses {access:?}");
        }
        pass(&image, EXIT_LIMIT, || listing_of(&pids))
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
            (Some(refused[2]), "end")
        ]
    );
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

/// A failure stands when the check that would have explained it fails too, and so does a process of the service. The
/// failed check is in the debug log.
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
            .with_max_level(tracing::Level::DEBUG)
            .finish(),
    );

    let failure = unless_exiting(
        pid,
        only_waitable.try_clone().expect("clone the handle"),
        true,
        Err(ProcessFailure::StillRunning),
    );
    let service = unless_exiting(pid, only_waitable, true, Ok(Found::Service));

    drop(guard);
    assert!(child.release_and_wait().success());
    assert!(
        matches!(failure, Err(ProcessFailure::StillRunning)),
        "not the failure given: {}",
        shown(failure)
    );
    assert_eq!(shown(service), "service");
    let log = log.snapshot_string();
    assert_eq!(log.lines().count(), 2, "{log}");
    let denied = io::Error::from_raw_os_error(5).to_string();
    for part in [
        "DEBUG",
        "whether the process is exiting",
        &format!("pid={pid}"),
        &denied,
    ] {
        assert!(log.lines().all(|line| line.contains(part)), "no {part:?} in: {log}");
    }
}

/// A process that says it runs none of the files may only have stopped saying so in its exit. If that cannot be told, it
/// is a failure, and not one to ask which file it runs.
#[skuld::test]
fn a_process_that_cannot_be_asked_whether_it_is_exiting_is_not_taken_for_one_that_runs_none_of_the_files() {
    let mut child = EchoChild::spawn();
    let pid = child.pid();
    let only_waitable = open(pid, PROCESS_SYNCHRONIZE).expect("open the child");

    let got = unless_exiting(pid, only_waitable, false, Ok(Found::NotRunning));

    assert!(child.release_and_wait().success());
    let denied = io::Error::from_raw_os_error(5);
    assert_eq!(
        shown(got),
        format!("could not be asked whether it is exiting: {denied}")
    );
}

/// A leftover that cannot be opened is reported, once however often it is tried, and the processes running the image are
/// ended.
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
