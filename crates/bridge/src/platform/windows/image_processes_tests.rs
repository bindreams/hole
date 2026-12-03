use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use windows::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE};

use super::{
    end_listed, image_files, EndFailure, EndProcessesError, EndReport, LeftoverFailure, ProcessFailure, EXIT_LIMIT,
    HOLD_ACCESS, IMAGE_QUERY_ACCESS,
};
use crate::disable_record::{ProcessListEntry, Stamp};
use crate::test_support::dacl::set_process_dacl;
use crate::test_support::reap_child::EchoChild;

/// A copy of this test binary at `folder/hole.exe`, for echo children to run.
fn hole_exe(folder: &Path) -> PathBuf {
    std::fs::create_dir_all(folder).unwrap();
    let image = folder.join("hole.exe");
    std::fs::copy(std::env::current_exe().expect("current_exe"), &image).unwrap();
    image
}

/// The system process list, without the processes of other tests and of the machine: only those in `pids`.
fn listing_of(pids: &[u32]) -> io::Result<Vec<ProcessListEntry>> {
    let mut listed = Stamp::listed_processes()?;
    listed.retain(|process| pids.contains(&process.pid));
    Ok(listed)
}

/// A pass over `image` and its leftovers, of the processes `list` lists, on a machine with no `HoleBridge` service.
fn pass(
    image: &Path,
    limit: Duration,
    list: impl FnMut() -> io::Result<Vec<ProcessListEntry>>,
) -> Result<EndReport, EndProcessesError> {
    let (files, failures) = image_files(image).expect("open the image");
    end_listed(&files, failures, limit, list, || Ok(None))
}

/// The processes `got` reports as failures, by id and kind.
fn failed(got: &Result<EndReport, EndProcessesError>) -> Vec<(u32, &'static str)> {
    let Err(EndProcessesError::Unfinished(failures)) = got else {
        panic!("the pass reported no failure: {got:?}");
    };
    failures
        .iter()
        .map(|failure| match failure {
            EndFailure::Process { pid, failure } => {
                let kind = match failure {
                    ProcessFailure::Ask(_) => "ask",
                    ProcessFailure::End(_) => "end",
                    ProcessFailure::Wait(_) => "wait",
                    ProcessFailure::StillRunning => "still running",
                };
                (*pid, kind)
            }
            other => panic!("not a process's failure: {other:?}"),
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
        assert_eq!(failed(&got), [(pid, "still running")], "{}", runs.display());
        drop(hold);
        exiting.release_and_wait();
    }
}

/// A wait that runs out does not end the pass: the processes of one more list are dealt with, and reported.
#[skuld::test]
fn a_process_first_listed_after_a_wait_ran_out_is_reported_too() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut children = [EchoChild::spawn_from(&image), EchoChild::spawn_from(&image)];
    let holds = children.each_mut().map(EchoChild::terminate_and_hold_exit);
    let [first, later] = children.each_ref().map(EchoChild::pid);
    let mut lists = vec![vec![first, later], vec![first]];

    let got = pass(&image, Duration::ZERO, || {
        listing_of(&lists.pop().expect("a list read after the last one stated"))
    });

    assert_eq!(failed(&got), [(first, "still running"), (later, "still running")]);
    drop(holds);
    // The later child first: a child holds the control sockets of those spawned before it.
    for child in children.iter_mut().rev() {
        child.release_and_wait();
    }
}

/// A process listed only once the limit has passed is dealt with as any other, without a wait, and no list is read
/// after that one.
#[skuld::test]
fn a_process_first_listed_after_the_limit_is_asked_and_ended() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut namesake = EchoChild::spawn_from(&hole_exe(&dir.path().join("elsewhere")));
    let mut later_namesake = EchoChild::spawn_from(&dir.path().join("elsewhere").join("hole.exe"));
    let mut later = EchoChild::spawn_from(&image);
    let pids = [namesake.pid(), later_namesake.pid(), later.pid()];
    let mut lists = vec![pids.to_vec(), vec![pids[0]]];

    let got = pass(&image, Duration::ZERO, || {
        listing_of(&lists.pop().expect("a list read after the last one stated"))
    });

    assert!(!later.release_and_wait().success(), "it was not ended: {got:?}");
    assert!(later_namesake.release_and_wait().success(), "{got:?}");
    assert!(namesake.release_and_wait().success(), "{got:?}");
    // Nothing waits for its exit, so it may or may not be over when it is looked at.
    match &got {
        Ok(report) => assert_eq!(report.exited, 1),
        Err(_) => assert_eq!(failed(&got), [(pids[2], "still running")]),
    }
}

/// A service process started before the service had its SID carries none. The SCM still names it.
#[skuld::test]
fn a_process_the_scm_names_as_the_service_s_is_left_running_and_reported() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut service = EchoChild::spawn_from(&image);
    let mut running = EchoChild::spawn_from(&image);
    let (service_pid, running_pid) = (service.pid(), running.pid());
    let (files, failures) = image_files(&image).expect("open the image");

    let got = end_listed(
        &files,
        failures,
        EXIT_LIMIT,
        || listing_of(&[service_pid, running_pid]),
        || Ok(Some(service_pid)),
    );

    assert!(
        !running.release_and_wait().success(),
        "the other was not ended: {got:?}"
    );
    assert!(service.release_and_wait().success(), "the service was ended: {got:?}");
    assert_eq!(
        got.expect("the pass"),
        EndReport {
            exited: 1,
            services_left: vec![service_pid],
        }
    );
}

/// A process that may be the service's is not ended.
#[skuld::test]
fn a_process_is_reported_and_not_ended_if_the_scm_cannot_be_asked() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut running = EchoChild::spawn_from(&image);
    let pid = running.pid();
    let (files, failures) = image_files(&image).expect("open the image");

    let got = end_listed(
        &files,
        failures,
        EXIT_LIMIT,
        || listing_of(&[pid]),
        || Err(io::Error::other("the SCM refused")),
    );

    assert!(running.release_and_wait().success(), "it was ended: {got:?}");
    assert_eq!(failed(&got), [(pid, "ask")]);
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
/// `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION` for everyone: enough to hold a process, and not to ask it.
const HELD_BUT_NOT_ASKED: &str = "D:(A;;0x101000;;;WD)";
/// [`HELD_BUT_NOT_ASKED`] and `PROCESS_QUERY_INFORMATION`: everything but the right to end it.
const ASKED_BUT_NOT_ENDED: &str = "D:(A;;0x101400;;;WD)";

/// A process that cannot be opened, asked or ended is reported once the others are ended.
#[skuld::test]
fn a_process_that_cannot_be_opened_asked_or_ended_is_reported_and_the_others_are_ended() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut refusing = [NO_ACCESS, HELD_BUT_NOT_ASKED, ASKED_BUT_NOT_ENDED].map(|dacl| {
        let child = EchoChild::spawn_from(&image);
        set_process_dacl(&child, dacl);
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
        assert!(child.release_and_wait().success(), "a refusing process was ended");
    }
    let mut reported = failed(&got);
    reported.sort_by_key(|(pid, _)| refused.iter().position(|refused| refused == pid));
    assert_eq!(
        reported,
        [(refused[0], "ask"), (refused[1], "ask"), (refused[2], "end")]
    );
}

/// The service's process is told from the SCM's id of it even if it does not say which file it runs.
#[skuld::test]
fn a_process_that_cannot_be_asked_is_left_running_if_the_scm_names_it_as_the_service_s() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut service = EchoChild::spawn_from(&image);
    set_process_dacl(&service, HELD_BUT_NOT_ASKED);
    let pid = service.pid();
    let (files, failures) = image_files(&image).expect("open the image");

    let got = util::dir::testing::as_unprivileged_thread(|| {
        // SAFETY: plain FFI call.
        let opened = unsafe { OpenProcess(IMAGE_QUERY_ACCESS, false, pid) };
        assert!(opened.is_err(), "precondition: the process refuses to be asked");
        end_listed(&files, failures, EXIT_LIMIT, || listing_of(&[pid]), || Ok(Some(pid)))
    });

    assert!(service.release_and_wait().success(), "the service was ended: {got:?}");
    assert_eq!(
        got.expect("the pass"),
        EndReport {
            exited: 0,
            services_left: vec![pid],
        }
    );
}

/// A process that cannot be opened because it has exited is no failure.
#[skuld::test]
fn a_listed_process_that_has_exited_is_no_failure() {
    let dir = tempfile::tempdir().unwrap();
    let image = hole_exe(dir.path());
    let mut exited = EchoChild::spawn_from(&image);
    set_process_dacl(&exited, NO_ACCESS);
    let listed = listing_of(&[exited.pid()]).expect("list");
    // Held by the child's own handle, so the id still names the exited process, and opening it is still refused.
    assert!(exited.release_and_wait().success());

    let got = util::dir::testing::as_unprivileged_thread(|| {
        // SAFETY: plain FFI call.
        let opened = unsafe { OpenProcess(HOLD_ACCESS, false, listed[0].pid) };
        assert!(opened.is_err(), "precondition: the exited process refuses the open");
        pass(&image, EXIT_LIMIT, || Ok(listed.clone()))
    });

    assert_eq!(got.expect("an exited process failed the pass"), EndReport::default());
}

/// A leftover that cannot be opened is reported once the processes running the image are ended.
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
    let Err(EndProcessesError::Unfinished(failures)) = &got else {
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
