use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, WaitForSingleObject, INFINITE, PROCESS_SYNCHRONIZE,
};

use super::{
    has_exited, open_process, opened_from_token_read, scan_service_processes, terminated_or_gone, ExitWait,
    HostProcesses, ServiceProcesses, ServiceSid,
};
use crate::disable_record::Stamp;
use crate::platform::os::process_exit::end_process;
use crate::service_scm::call_error::{
    io_error_is_a_refused_process_open, scm_call_error, ScmCall, ScmCallError, ERROR_ACCESS_DENIED,
};
use crate::service_scm::hold::{Basis, Opened, ProcessSource, Reading};
use crate::service_scm::scan::{ListedProcess, ProcessEnumerator};
use crate::service_scm::{Observed, ReportedPid};
use crate::test_support::dacl::{set_object_dacl, HELD_BUT_NOT_ASKED};
use crate::test_support::reap_child::EchoChild;

const VALID: Basis = Basis::Named(ReportedPid::Valid);
const MAY_BE_INVALID: Basis = Basis::Named(ReportedPid::MayBeInvalid);

fn read_failed(call: ScmCall, code: u32) -> io::Result<bool> {
    Err(ScmCallError { call, code }.into_io())
}

fn never_exited(_: &()) -> io::Result<bool> {
    Ok(false)
}

#[skuld::test]
fn a_token_that_carries_the_sid_is_the_service_on_every_basis() {
    for basis in [VALID, MAY_BE_INVALID, Basis::Scanned] {
        let got = opened_from_token_read((), basis, Ok(true), never_exited);
        assert!(matches!(got, Ok(Opened::Service(()))), "{basis:?}");
    }
}

#[skuld::test]
fn a_token_that_lacks_the_sid_is_not_the_service_on_every_basis() {
    for basis in [VALID, MAY_BE_INVALID, Basis::Scanned] {
        let got = opened_from_token_read((), basis, Ok(false), never_exited);
        assert!(matches!(got, Ok(Opened::NotTheService)), "{basis:?}");
    }
}

/// The service's own token is readable by SYSTEM and by an elevated
/// administrator, so where the SCM names the id and the id is valid, a token
/// that cannot be read is the service's own process: failing is the answer,
/// as the refused open of its process, not a process to leave behind.
#[skuld::test]
fn a_denied_token_on_a_valid_id_is_a_refused_open() {
    let got = opened_from_token_read((), VALID, read_failed(ScmCall::OpenProcessToken, 5), never_exited);
    let error = got.expect_err("an unreadable service process fails");
    assert!(io_error_is_a_refused_process_open(&error), "{error}");
    let got = opened_from_token_read((), VALID, read_failed(ScmCall::GetTokenInformation, 5), never_exited);
    assert!(io_error_is_a_refused_process_open(&got.expect_err("fails")));
}

/// Where the id may name anything, or when every process on the host is
/// looked at, a denial is some other principal's process.
#[skuld::test]
fn a_denied_token_where_a_stranger_is_possible_is_not_the_service() {
    for basis in [MAY_BE_INVALID, Basis::Scanned] {
        let got = opened_from_token_read((), basis, read_failed(ScmCall::OpenProcessToken, 5), never_exited);
        assert!(matches!(got, Ok(Opened::NotTheService)), "{basis:?}");
    }
}

/// A failure that is not a denial proves nothing about whose process it is:
/// fatal for an id the SCM named, reported for a scan.
#[skuld::test]
fn another_token_failure_is_fatal_for_a_named_id_and_undetermined_for_a_scan() {
    for basis in [VALID, MAY_BE_INVALID] {
        let got = opened_from_token_read((), basis, read_failed(ScmCall::GetTokenInformation, 122), never_exited);
        let error = got.expect_err("fails");
        assert!(io_error_is_a_refused_process_open(&error), "{basis:?}: {error}");
    }
    let got = opened_from_token_read(
        (),
        Basis::Scanned,
        read_failed(ScmCall::GetTokenInformation, 122),
        never_exited,
    );
    assert!(matches!(got, Ok(Opened::Undetermined { code: Some(122) })));
}

/// A token read can fail because the process is exiting under it; that is the
/// process being gone, whatever the basis says a denial means.
#[skuld::test]
fn a_token_that_cannot_be_read_from_a_process_that_has_exited_is_no_process() {
    for basis in [VALID, MAY_BE_INVALID, Basis::Scanned] {
        let got = opened_from_token_read((), basis, read_failed(ScmCall::OpenProcessToken, 5), |_| Ok(true));
        assert!(matches!(got, Ok(Opened::NoSuchProcess)), "{basis:?}");
    }
}

/// The real read that fails: a handle opened without
/// `PROCESS_QUERY_LIMITED_INFORMATION` cannot open its token, whatever the
/// caller's rights.
#[skuld::test]
fn a_process_whose_token_the_handle_cannot_open_is_not_readable() {
    // SAFETY: plain FFI call.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, GetCurrentProcessId()) }
        .expect("open this process for synchronization only");
    // SAFETY: `OpenProcess` returned a new handle this value now owns.
    let process = unsafe { OwnedHandle::from_raw_handle(handle.0) };
    let read = ServiceSid::everyone()
        .is_in_token_of(&process)
        .map_err(ScmCallError::into_io);
    assert!(read.is_err(), "the token cannot be read through this handle: {read:?}");
    let for_a_scan = opened_from_token_read(process, Basis::Scanned, read, has_exited);
    assert!(matches!(for_a_scan, Ok(Opened::NotTheService)));
}

/// The real open of an id no process has.
#[skuld::test]
fn an_id_no_process_has_is_no_process() {
    // 0xFFFF_FFFC is a multiple of four and above any id the system hands out.
    let got = open_process(0xFFFF_FFFC, &ServiceSid::everyone(), VALID);
    assert!(matches!(got, Ok(Opened::NoSuchProcess)), "{:?}", got.err());
}

/// The scan for a SID every token carries finds the live processes this
/// caller can read, and never the calling one.
#[skuld::test]
fn the_scan_skips_the_calling_process_and_finds_others() {
    let found = scan_service_processes(&ServiceSid::everyone()).expect("scan");
    let this = std::process::id();
    assert!(
        found.alive.iter().all(|(pid, _)| *pid != this),
        "the scan took the calling process for one to wait on"
    );
    assert!(
        !found.alive.is_empty(),
        "the scan found no other process this caller can read (the test runner's parent is one)"
    );
}

/// A SID no token carries finds nothing, however many processes are read.
#[skuld::test]
fn the_scan_for_a_sid_nothing_carries_finds_nothing() {
    let found = scan_service_processes(&ServiceSid::nothing_carries()).expect("scan");
    assert!(found.alive.is_empty());
}

/// A live process held is counted; nothing held is not.
#[skuld::test]
fn service_processes_count_what_they_hold() {
    let mut processes = ServiceProcesses::default();
    assert_eq!(processes.held(), 0);
    // SAFETY: plain FFI call.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, GetCurrentProcessId()) }
        .expect("open this process for synchronization only");
    // SAFETY: `OpenProcess` returned a new handle this value now owns.
    let this = unsafe { OwnedHandle::from_raw_handle(handle.0) };
    processes.holds.adopt(std::process::id(), this);
    assert_eq!(processes.held(), 1);
}

/// The listing is the host's real processes, and omits the System Idle Process
/// (id 0), which is listed and never opens.
#[skuld::test]
fn the_listing_has_this_process_and_not_the_idle_process() {
    let listed = HostProcesses {
        service: &ServiceSid::everyone(),
    }
    .list()
    .expect("list");
    let pids: Vec<u32> = listed.iter().map(|process| process.pid).collect();
    assert!(pids.contains(&std::process::id()), "{pids:?}");
    assert!(!pids.contains(&0), "the idle process is listed");
}

/// The listing names a process by id and creation time. An id held by a process
/// created at another time is the OS's reuse of it: the listed process is gone,
/// and the stranger's token (whatever it carries) says nothing about it.
#[skuld::test]
fn an_id_held_by_a_process_with_another_creation_time_is_no_process() {
    let child = EchoChild::spawn();
    let stamp = Stamp::of_listed_process(child.pid())
        .expect("snapshot")
        .expect("the child is listed");
    for (service, same) in [
        (ServiceSid::everyone(), "Service"),
        (ServiceSid::nothing_carries(), "NotTheService"),
    ] {
        let mut host = HostProcesses { service: &service };
        let open = |host: &mut HostProcesses<'_>, created: u64| {
            host.open(ListedProcess {
                pid: stamp.pid,
                created,
            })
            .expect("open")
        };
        for created in [stamp.created.wrapping_add(1), stamp.created.wrapping_sub(1), 0] {
            let got = open(&mut host, created);
            assert!(matches!(got, Opened::NoSuchProcess), "{same}, created {created}");
        }
        match (open(&mut host, stamp.created), same) {
            (Opened::Service(_), "Service") | (Opened::NotTheService, "NotTheService") => {}
            (_, _) => panic!("the process with the listed creation time is {same}"),
        }
    }
}

/// A held process only a scan found does not exit on its own: the terminating
/// wait ends it, where a wait on its own exit would never return.
/// The child parks until its control socket closes, which this test keeps open.
#[skuld::test]
fn the_terminating_wait_ends_an_orphan_that_would_not_exit() {
    let child = EchoChild::spawn();
    // SAFETY: plain FFI call.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, child.pid()) }.expect("open the child");
    // SAFETY: `OpenProcess` returned a new handle this value now owns.
    let held = unsafe { OwnedHandle::from_raw_handle(handle.0) };
    let mut processes = ServiceProcesses::default();
    processes.holds.adopt(child.pid(), held);
    assert!(
        processes.holds.any_alive(has_exited).expect("state read"),
        "the child is up"
    );

    processes
        .await_exits(ExitWait::TerminateOrphansThenWait)
        .expect("terminate and wait");
    assert!(
        !processes.holds.any_alive(has_exited).expect("state read"),
        "a held process is still alive after the terminating wait"
    );
}

/// The handle a retirement holds process `pid` on. `Everyone` stands for the service's SID.
fn hold_as_the_services(pid: u32) -> OwnedHandle {
    match open_process(pid, &ServiceSid::everyone(), Basis::Scanned).expect("open the child") {
        Opened::Service(process) => process,
        _ => panic!("the child's token carries Everyone"),
    }
}

/// Windows may refuse `TerminateProcess` on a process whose exit has begun. Such an orphan counts as ended, and stays
/// held for the wait on its exit.
#[skuld::test]
fn an_orphan_whose_exit_has_begun_counts_as_ended() {
    let mut orphan = EchoChild::spawn();
    let mut processes = ServiceProcesses::default();
    processes.holds.adopt(orphan.pid(), hold_as_the_services(orphan.pid()));
    let hold = orphan.terminate_and_hold_exit();
    assert!(
        !orphan.is_signalled(),
        "precondition: the orphan's exit has not completed"
    );
    let refused = end_process(orphan.pid()).expect_err("precondition: Windows refuses to end the orphan");
    assert_eq!(
        (refused.call, refused.code),
        (ScmCall::TerminateProcess, ERROR_ACCESS_DENIED)
    );

    let ended = processes.terminate_live();
    let still_alive = processes.holds.any_alive(has_exited);
    drop(hold);
    orphan.release_and_wait();

    ended.expect("an orphan whose exit has begun is ended");
    assert!(
        still_alive.expect("state read"),
        "the wait has no exit left to wait for"
    );
}

/// A live orphan that refuses the terminate right is not ended, and the failure names the refused call.
#[skuld::test]
fn an_orphan_that_refuses_to_be_ended_and_is_not_exiting_is_an_error() {
    let mut orphan = EchoChild::spawn();
    set_object_dacl(&orphan, HELD_BUT_NOT_ASKED);
    let pid = orphan.pid();

    let ended = util::dir::testing::as_unprivileged_thread(|| {
        let mut processes = ServiceProcesses::default();
        processes.holds.adopt(pid, hold_as_the_services(pid));
        processes.terminate_live()
    });

    assert!(orphan.release_and_wait().success(), "it was ended: {ended:?}");
    let error = ended.expect_err("the orphan is still running");
    let typed = scm_call_error(&error).expect("the failure is typed");
    assert_eq!((typed.call, typed.code), (ScmCall::OpenProcess, ERROR_ACCESS_DENIED));
}

/// A source for which the SCM names `child` as the running service's process.
struct NamesChild(u32);

impl ProcessSource for NamesChild {
    type Process = OwnedHandle;

    fn read(&mut self) -> io::Result<Reading> {
        Ok(Reading {
            observed: Observed::Running,
            pid: self.0,
        })
    }

    fn open(&mut self, pid: u32, _: Basis) -> io::Result<Opened<OwnedHandle>> {
        Ok(Opened::Service(open_for_waiting(pid)))
    }

    fn has_exited(&mut self, process: &OwnedHandle) -> io::Result<bool> {
        has_exited(process)
    }
}

fn open_for_waiting(pid: u32) -> OwnedHandle {
    // SAFETY: plain FFI call.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) }.expect("open the child");
    // SAFETY: `OpenProcess` returned a new handle this value now owns.
    unsafe { OwnedHandle::from_raw_handle(handle.0) }
}

/// The service's own process, named by the SCM, outlives STOPPED: the terminating
/// wait waits on it and ends only the orphan a scan found beside it. The service
/// is held first and the orphan second, and the terminating wait walks them in
/// that order, so the orphan's exit shows the walk is past the service's
/// process. The service's process is then released: it exits by itself with
/// status 0, and a terminate would have left another status.
#[skuld::test]
fn the_terminating_wait_waits_on_the_services_own_process_and_ends_only_the_orphan() {
    let mut service = EchoChild::spawn();
    let mut orphan = EchoChild::spawn();
    let mut processes = ServiceProcesses::default();
    processes
        .look(&mut NamesChild(service.pid()))
        .expect("hold the named process");
    processes.holds.adopt(orphan.pid(), open_for_waiting(orphan.pid()));
    assert_eq!(processes.held(), 2);
    let orphan_exit = open_for_waiting(orphan.pid());

    let waiting = std::thread::spawn(move || processes.await_exits(ExitWait::TerminateOrphansThenWait));
    // SAFETY: `orphan_exit` is the live handle this test owns.
    let waited = unsafe { WaitForSingleObject(HANDLE(orphan_exit.as_raw_handle()), INFINITE) };
    assert_eq!(waited, WAIT_OBJECT_0, "the orphan is ended by the terminating wait");

    let status = service.release_and_wait();
    assert!(status.success(), "the service's own process was terminated: {status:?}");
    waiting
        .join()
        .expect("the wait did not panic")
        .expect("the wait ends once both are gone");
    orphan.release_and_wait();
}

/// Outside STOPPED the wait covers every held process, a scan's included, ends
/// none of them, and returns when its interval passes with one still alive, so
/// the caller can look at the SCM again. A wake is not an exit: the processes are
/// untouched, and the same wait returns with every process gone once they have
/// exited.
#[skuld::test]
fn the_paced_wait_wakes_on_a_live_process_a_scan_found_and_ends_none() {
    // The orphan is spawned first: a child inherits the control sockets of the
    // children spawned before it, which would keep their EOF from arriving.
    let mut orphan = EchoChild::spawn();
    let mut service = EchoChild::spawn();
    let mut processes = ServiceProcesses::default();
    processes
        .look(&mut NamesChild(service.pid()))
        .expect("hold the named process");
    processes.holds.adopt(orphan.pid(), open_for_waiting(orphan.pid()));
    let interval = Some(1);

    // Both are alive and held, the orphan only by a scan: the wait returns
    // with both still alive.
    processes.wait_on_each(interval).expect("wait");
    for (what, pid) in [("service's process", service.pid()), ("orphan", orphan.pid())] {
        assert!(
            !has_exited(&open_for_waiting(pid)).expect("state read"),
            "the paced wait ended the {what}"
        );
    }
    // The service's own process is the first held, so it is the one that has
    // to exit for the wait to reach the orphan.
    assert!(service.release_and_wait().success(), "the service's process was ended");
    processes.wait_on_each(interval).expect("wait");
    assert!(
        !has_exited(&open_for_waiting(orphan.pid())).expect("state read"),
        "the paced wait ended the orphan"
    );

    assert!(orphan.release_and_wait().success(), "the orphan was ended");
    processes.wait_on_each(interval).expect("wait");
    assert!(
        !processes.holds.any_alive(has_exited).expect("state read"),
        "a held process is alive after the wait saw every one exit"
    );
}

/// With no processes held there is nothing to wake for.
#[skuld::test]
fn a_wait_over_nothing_held_returns() {
    let processes = ServiceProcesses::default();
    for interval in [None, Some(1)] {
        processes.wait_on_each(interval).expect("wait");
    }
}

/// With nothing held the paced wait has no process to block on, and still takes
/// its interval: a caller that looks again straight after would scan and query
/// the SCM back to back. Without an interval nothing is waited for.
#[skuld::test]
fn the_paced_wait_with_nothing_held_takes_its_interval() {
    const INTERVAL_MILLIS: u32 = 300;
    let processes = ServiceProcesses::default();
    // Test of timing: the delay is the behavior under test.
    let started = std::time::Instant::now();
    processes.wait_on_each(Some(INTERVAL_MILLIS)).expect("wait");
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(INTERVAL_MILLIS.into()),
        "the paced wait with nothing held returned early: {:?}",
        started.elapsed()
    );
    processes
        .wait_on_each(None)
        .expect("nothing held is nothing to wait for");
}

/// The call a failed attempt to end a process names is the call that failed, also when Windows does not say whether the
/// process is exiting.
#[skuld::test]
fn a_failed_attempt_to_end_a_process_names_the_call_that_failed() {
    for call in [ScmCall::OpenProcess, ScmCall::TerminateProcess] {
        for exit_has_begun in [Some(false), None] {
            let error = terminated_or_gone(&(), Err(ScmCallError { call, code: 5 }), |_| {
                exit_has_begun.ok_or_else(|| io::Error::from_raw_os_error(6))
            })
            .expect_err("the process is not known to be exiting");
            let typed = scm_call_error(&error).expect("the failure is typed");
            assert_eq!(
                (typed.call, typed.code),
                (call, 5),
                "exit has begun: {exit_has_begun:?}"
            );
        }
    }
}

/// A process whose exit has begun is ended, whichever call failed; the failure
/// is in the debug log.
#[skuld::test]
fn a_process_whose_exit_has_begun_is_ended_and_the_failure_is_debug_logged() {
    use crate::test_support::log_capture::VecWriter;
    use garter::tracing_test::set_default_in_current_thread;

    let writer = VecWriter::new();
    let _guard = set_default_in_current_thread(
        tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish(),
    );

    for call in [ScmCall::OpenProcess, ScmCall::TerminateProcess] {
        terminated_or_gone(&(), Err(ScmCallError { call, code: 5 }), |_| Ok(true)).expect("its exit has begun");
    }
    terminated_or_gone(&(), Ok(()), |_| {
        panic!("a process that was ended is not asked whether its exit has begun")
    })
    .expect("it was ended");

    let log = writer.snapshot_string();
    assert_eq!(log.lines().filter(|line| line.contains("DEBUG")).count(), 2, "{log}");
    assert!(log.contains("OpenProcess failed"), "{log}");
    assert!(log.contains("TerminateProcess failed"), "{log}");
}
