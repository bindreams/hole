use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, WaitForSingleObject, INFINITE, PROCESS_SYNCHRONIZE,
};

use windows::Win32::Foundation::{
    STATUS_ACCESS_DENIED, STATUS_INVALID_HANDLE, STATUS_PROCESS_IS_TERMINATING, STATUS_UNSUCCESSFUL,
};

use super::{
    end_process, has_exited, open_process, opened_from_token_read, scan_service_processes, terminated_or_gone,
    EndFailure, ExitWait, HeldProcesses, HostProcesses, Membership, ServiceSid,
};
use crate::disable_record::Stamp;
use crate::service_scm::call_error::{io_error_is_a_refused_process_open, win32_call_error, Win32Call, Win32CallError};
use crate::service_scm::hold::{Basis, Opened, ProcessSource, Reading};
use crate::service_scm::scan::{ListedProcess, ProcessEnumerator};
use crate::service_scm::{Observed, ReportedPid};
use crate::test_support::reap_child::EchoChild;

const VALID: Basis = Basis::Named(ReportedPid::Valid);
const MAY_BE_INVALID: Basis = Basis::Named(ReportedPid::MayBeInvalid);

fn read_failed<T>(call: Win32Call, code: u32) -> io::Result<T> {
    Err(Win32CallError { call, code }.into_io())
}

fn never_exited(_: &()) -> io::Result<bool> {
    Ok(false)
}

#[skuld::test]
fn a_token_that_carries_the_sid_is_the_service_on_every_basis() {
    for basis in [VALID, MAY_BE_INVALID, Basis::Scanned] {
        let got = opened_from_token_read((), basis, Ok(Membership::Wanted), never_exited);
        assert!(matches!(got, Ok(Opened::Wanted(()))), "{basis:?}");
    }
}

#[skuld::test]
fn a_token_that_lacks_the_sid_is_not_the_service_on_every_basis() {
    for basis in [VALID, MAY_BE_INVALID, Basis::Scanned] {
        let got = opened_from_token_read((), basis, Ok(Membership::NotWanted), never_exited);
        assert!(matches!(got, Ok(Opened::NotWanted)), "{basis:?}");
    }
}

/// The service's own token is readable by SYSTEM and by an elevated
/// administrator, so where the SCM names the id and the id is valid, a token
/// that cannot be read is the service's own process: failing is the answer,
/// as the refused open of its process, not a process to leave behind.
#[skuld::test]
fn a_denied_token_on_a_valid_id_is_a_refused_open() {
    let got = opened_from_token_read((), VALID, read_failed(Win32Call::OpenProcessToken, 5), never_exited);
    let error = got.expect_err("an unreadable service process fails");
    assert!(io_error_is_a_refused_process_open(&error), "{error}");
    let got = opened_from_token_read((), VALID, read_failed(Win32Call::GetTokenInformation, 5), never_exited);
    assert!(io_error_is_a_refused_process_open(&got.expect_err("fails")));
}

/// Where the id may name anything, or when every process on the host is
/// looked at, a denial is some other principal's process.
#[skuld::test]
fn a_denied_token_where_a_stranger_is_possible_is_not_the_service() {
    for basis in [MAY_BE_INVALID, Basis::Scanned] {
        let got = opened_from_token_read((), basis, read_failed(Win32Call::OpenProcessToken, 5), never_exited);
        assert!(matches!(got, Ok(Opened::NotWanted)), "{basis:?}");
    }
}

/// A failure that is not a denial proves nothing about whose process it is:
/// fatal for an id the SCM named, reported for a scan.
#[skuld::test]
fn another_token_failure_is_fatal_for_a_named_id_and_undetermined_for_a_scan() {
    for basis in [VALID, MAY_BE_INVALID] {
        let got = opened_from_token_read(
            (),
            basis,
            read_failed(Win32Call::GetTokenInformation, 122),
            never_exited,
        );
        let error = got.expect_err("fails");
        assert!(io_error_is_a_refused_process_open(&error), "{basis:?}: {error}");
    }
    let got = opened_from_token_read(
        (),
        Basis::Scanned,
        read_failed(Win32Call::GetTokenInformation, 122),
        never_exited,
    );
    assert!(matches!(got, Ok(Opened::Undetermined { code: Some(122) })));
}

/// A token read can fail because the process is exiting under it; that is the
/// process being gone, whatever the basis says a denial means.
#[skuld::test]
fn a_token_that_cannot_be_read_from_a_process_that_has_exited_is_no_process() {
    for basis in [VALID, MAY_BE_INVALID, Basis::Scanned] {
        let got = opened_from_token_read((), basis, read_failed(Win32Call::OpenProcessToken, 5), |_| Ok(true));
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
    let read = ServiceSid::everyone().is_in_token_of(&process);
    assert!(read.is_err(), "the token cannot be read through this handle: {read:?}");
    let for_a_scan = opened_from_token_read(process, Basis::Scanned, read.map(Membership::wanted_if), has_exited);
    assert!(matches!(for_a_scan, Ok(Opened::NotWanted)));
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
    let mut processes = HeldProcesses::default();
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
        (ServiceSid::everyone(), "Wanted"),
        (ServiceSid::nothing_carries(), "NotWanted"),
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
            (Opened::Wanted(_), "Wanted") | (Opened::NotWanted, "NotWanted") => {}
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
    let mut processes = HeldProcesses::default();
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
        Ok(Opened::Wanted(open_for_waiting(pid)))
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
    let mut processes = HeldProcesses::default();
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
    let mut processes = HeldProcesses::default();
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
    let processes = HeldProcesses::default();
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
    let processes = HeldProcesses::default();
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

fn end_failed(failure: EndFailure) -> Result<(), EndFailure> {
    Err(failure)
}

/// Only the kernel's answer that the process is already terminating says it is going away. Every other failure of the
/// end, the open of it or the end itself with any other status (`STATUS_ACCESS_DENIED` among them, which maps to the
/// same Win32 code), is a refusal.
#[skuld::test]
fn only_a_process_the_kernel_calls_terminating_is_going_away() {
    let table: [(EndFailure, bool); 6] = [
        (EndFailure::Open(5), false),
        (EndFailure::Open(87), false),
        (EndFailure::Terminate(STATUS_PROCESS_IS_TERMINATING), true),
        (EndFailure::Terminate(STATUS_ACCESS_DENIED), false),
        (EndFailure::Terminate(STATUS_INVALID_HANDLE), false),
        (EndFailure::Terminate(STATUS_UNSUCCESSFUL), false),
    ];
    for (failure, going_away) in table {
        assert_eq!(failure.is_going_away(), going_away, "{failure:?}");
    }
}

/// A refused end names the call that refused: the open to end the process, or the end itself with any status but the
/// one a process already going away gives.
#[skuld::test]
fn a_refused_end_names_the_call_that_refused() {
    let table = [
        (EndFailure::Open(5), Win32Call::OpenProcess, 5),
        (
            EndFailure::Terminate(STATUS_ACCESS_DENIED),
            Win32Call::NtTerminateProcess,
            5,
        ),
        (
            EndFailure::Terminate(STATUS_INVALID_HANDLE),
            Win32Call::NtTerminateProcess,
            6,
        ),
    ];
    for (failure, call, code) in table {
        let error =
            terminated_or_gone(7, &(), end_failed(failure), never_exited).expect_err("the process is still running");
        let typed = win32_call_error(&error).expect("the failure is typed");
        assert_eq!((typed.call, typed.code), (call, code), "{failure:?}");
    }
}

/// The kernel answers a process whose end has begun with `STATUS_PROCESS_IS_TERMINATING` while its handle is not yet
/// signalled: the process is going away, and is waited on like one that was ended.
#[skuld::test]
fn a_process_already_going_away_is_no_refusal() {
    let processes = [1u32, 2];

    let got = super::terminate_each(
        processes.iter().map(|pid| (*pid, pid)),
        |_| Ok(false),
        |_| end_failed(EndFailure::Terminate(STATUS_PROCESS_IS_TERMINATING)),
    );

    assert!(
        got.is_empty(),
        "a process already going away was taken for a refusal: {got:?}"
    );
}

/// A live process whose end the kernel refuses for any other reason is refused, though the status maps to the Win32
/// code a process going away gives: waited on, it would be waited on for ever.
#[skuld::test]
fn a_live_process_whose_end_is_denied_is_a_refusal() {
    let processes = [1u32];

    let got = super::terminate_each(
        processes.iter().map(|pid| (*pid, pid)),
        |_| Ok(false),
        |_| end_failed(EndFailure::Terminate(STATUS_ACCESS_DENIED)),
    );

    let refused: Vec<_> = got
        .iter()
        .map(|refusal| {
            (
                refusal.pid,
                win32_call_error(&refusal.error).map(|typed| (typed.call, typed.code)),
            )
        })
        .collect();
    assert_eq!(refused, [(1, Some((Win32Call::NtTerminateProcess, 5)))]);
}

/// A process ended once is ended again only in name: the kernel answers the second end as one already going away, and
/// it is no refusal.
#[skuld::test]
fn a_process_ended_twice_is_going_away_the_second_time() {
    let mut child = EchoChild::spawn();
    // Held, so the id names this process for both ends.
    let held = open_for_waiting(child.pid());

    end_process(child.pid()).expect("the first end");
    let again = end_process(child.pid());

    assert_eq!(
        again,
        Err(EndFailure::Terminate(STATUS_PROCESS_IS_TERMINATING)),
        "the second end"
    );
    terminated_or_gone(child.pid(), &held, again, has_exited).expect("a process already going away is no refusal");
    assert!(!child.release_and_wait().success(), "the child was not ended");
}

/// A process that has exited is ended, whichever call failed; the failure is in the debug log.
#[skuld::test]
fn a_process_that_had_exited_is_ended_and_the_failure_is_debug_logged() {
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

    for failure in [EndFailure::Open(5), EndFailure::Terminate(STATUS_INVALID_HANDLE)] {
        terminated_or_gone(7, &(), end_failed(failure), |_| Ok(true)).expect("it had exited");
    }
    terminated_or_gone(7, &(), Ok(()), |_| {
        panic!("a process that was ended is not asked whether it exited")
    })
    .expect("it was ended");

    let log = writer.snapshot_string();
    assert_eq!(log.lines().filter(|line| line.contains("DEBUG")).count(), 2, "{log}");
    assert!(log.contains("OpenProcess failed"), "{log}");
    assert!(log.contains("NtTerminateProcess failed"), "{log}");
}

/// A process that refuses its end is recorded with its id, and does not keep the others from being ended.
#[skuld::test]
fn a_refused_end_is_recorded_with_its_pid_and_spares_no_other() {
    let ended = std::cell::RefCell::new(Vec::new());
    let processes = [1u32, 2, 3];

    let got = super::terminate_each(
        processes.iter().map(|pid| (*pid, pid)),
        |_| Ok(false),
        |pid| {
            ended.borrow_mut().push(pid);
            match pid {
                2 => end_failed(EndFailure::Open(5)),
                _ => Ok(()),
            }
        },
    );

    assert_eq!(*ended.borrow(), [1, 2, 3]);
    let refused: Vec<_> = got
        .iter()
        .map(|refusal| {
            (
                refusal.pid,
                win32_call_error(&refusal.error).map(|typed| (typed.call, typed.code)),
            )
        })
        .collect();
    assert_eq!(refused, [(2, Some((Win32Call::OpenProcess, 5)))]);
}

/// Every refused end is logged with the id of the process that refused it.
#[skuld::test]
fn every_refused_end_is_logged_with_its_pid() {
    use crate::test_support::log_capture::VecWriter;
    use garter::tracing_test::set_default_in_current_thread;

    let writer = VecWriter::new();
    let _guard = set_default_in_current_thread(
        tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_ansi(false)
            .finish(),
    );
    let processes = [41u32, 42, 43];

    let got = super::terminate_each(
        processes.iter().map(|pid| (*pid, pid)),
        |_| Ok(false),
        |pid| match pid {
            41 => Ok(()),
            _ => end_failed(EndFailure::Open(5)),
        },
    );

    assert_eq!(got.len(), 2);
    let log = writer.snapshot_string();
    let refused: Vec<&str> = log.lines().filter(|line| line.contains("could not be ended")).collect();
    assert_eq!(refused.len(), 2, "{log}");
    assert!(refused[0].contains("pid=42") && refused[1].contains("pid=43"), "{log}");
}

/// A process whose exit cannot be read does not keep the others from being ended, and is still ended itself: once it
/// is, the failed read is no failure.
#[skuld::test]
fn a_process_whose_exit_cannot_be_read_does_not_spare_the_others() {
    let ended = std::cell::RefCell::new(Vec::new());
    let processes = [1u32, 2, 3];

    let got = super::terminate_each(
        processes.iter().map(|pid| (*pid, pid)),
        |pid| match pid {
            1 => read_failed(Win32Call::WaitForSingleObject, 6),
            _ => Ok(false),
        },
        |pid| {
            ended.borrow_mut().push(pid);
            Ok(())
        },
    );

    assert_eq!(*ended.borrow(), [1, 2, 3]);
    assert!(got.is_empty(), "{got:?}");
}

/// A refused end of a process whose exit cannot then be read is the refusal.
#[skuld::test]
fn a_refused_end_of_a_process_whose_exit_cannot_be_read_is_reported() {
    let error = terminated_or_gone(7, &(), end_failed(EndFailure::Open(5)), |_| {
        read_failed(Win32Call::WaitForSingleObject, 6)
    })
    .expect_err("the process may still run");
    let typed = win32_call_error(&error).expect("the failure is typed");
    assert_eq!((typed.call, typed.code), (Win32Call::OpenProcess, 5));
}

/// `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION` for everyone: a process that can be waited on, not ended.
const OPEN_BUT_NOT_END: &str = "D:(A;;0x101000;;;WD)";

/// A process that refuses its end does not keep the terminating wait from the processes it ended: the wait returns
/// once they have exited, not before, and holds the refusal.
#[skuld::test]
fn the_terminating_wait_waits_out_every_ended_process_beside_one_that_refuses() {
    let mut refused = EchoChild::spawn();
    let ended = EchoChild::spawn();
    let mut processes = HeldProcesses::default();
    processes.holds.adopt(refused.pid(), open_for_waiting(refused.pid()));
    processes.holds.adopt(ended.pid(), open_for_waiting(ended.pid()));
    let ended_exit = open_for_waiting(ended.pid());
    crate::test_support::dacl::set_process_dacl(&refused, OPEN_BUT_NOT_END);
    let refused_pid = refused.pid();

    // An elevated runner's debug privilege would end the process whatever its access list says.
    let mut processes = util::dir::testing::as_unprivileged_thread(move || {
        // SAFETY: plain FFI call.
        let opened = unsafe { OpenProcess(windows::Win32::System::Threading::PROCESS_TERMINATE, false, refused_pid) };
        assert!(
            opened.is_err(),
            "precondition: this caller can still end the refused child"
        );
        processes
            .await_exits(ExitWait::TerminateOrphansThenWait)
            .expect("the wait ends once the ended process has exited");
        processes
    });

    assert!(
        has_exited(&ended_exit).expect("state read"),
        "the wait returned before the process it ended had exited"
    );
    let refusals = processes.take_refusals();
    assert_eq!(
        refusals.iter().map(|refusal| refusal.pid).collect::<Vec<_>>(),
        [refused.pid()]
    );
    assert!(
        refused.release_and_wait().success(),
        "the process that refused its end was ended"
    );
}

/// A read that failed on a process whose exit cannot be read either is resolved by its basis, as on a process that has
/// not exited: the failed exit read hides nothing.
#[skuld::test]
fn a_failed_read_whose_exit_cannot_be_read_is_resolved_by_its_basis() {
    let exit_unread = |_: &()| read_failed(Win32Call::WaitForSingleObject, 6);
    let got = opened_from_token_read(
        (),
        Basis::FileUser,
        read_failed(Win32Call::NtQueryInformationProcess, 5),
        exit_unread,
    );
    assert!(matches!(got, Ok(Opened::Undetermined { code: Some(5) })), "{got:?}");
    let got = opened_from_token_read(
        (),
        Basis::Scanned,
        read_failed(Win32Call::OpenProcessToken, 5),
        exit_unread,
    );
    assert!(matches!(got, Ok(Opened::NotWanted)), "{got:?}");
}
