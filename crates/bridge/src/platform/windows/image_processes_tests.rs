use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use windows::Win32::Foundation::FILETIME;
use windows::Win32::System::RestartManager::{
    RmConsole, RmCritical, RmExplorer, RmMainWindow, RmOtherWindow, RmService, RmStatusErrorOnStop, RmStatusRestarted,
    RmStatusRunning, RmStatusShutdownMasked, RmStatusStopped, RmStatusStoppedOther, RmStatusUnknown, RmUnknownApp,
    RM_APP_STATUS, RM_APP_TYPE, RM_PROCESS_INFO, RM_UNIQUE_PROCESS,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE};

use super::{
    answer_when_refused, end_processes_asking, end_processes_listed_by, is_protected, open_image, runs,
    EndProcessesError, ExitState, Fate, FileSession, FileUser, HeldProcesses, ImageAnswer, ImageSurvivors, ImageUsers,
    LeftoverFailure, Leftovers, Membership, ScanFinding, Survivors, Unfinished,
};
use crate::disable_record::{has_exited, Stamp};
use crate::platform::os::leftovers::leftovers_in;
use crate::platform::os::process_access::{IMAGE_HOLD_ACCESS, IMAGE_QUERY_ACCESS};
use crate::service_scm::call_error::{win32_call_error, Win32Call, Win32CallError};
use crate::service_scm::scan::Undetermined;
use crate::test_support::dacl::set_process_dacl;
use crate::test_support::reap_child::EchoChild;

/// `entry` with `name` as the service name the Restart Manager reports.
fn named_service(mut entry: RM_PROCESS_INFO, name: &str) -> RM_PROCESS_INFO {
    entry.strServiceShortName = [0; 64];
    for (slot, unit) in entry.strServiceShortName.iter_mut().zip(name.encode_utf16()) {
        *slot = unit;
    }
    entry
}

#[skuld::test]
fn a_service_is_known_by_its_service_name_and_left_running_and_the_system_process_is_passed_over() {
    let kinds = [
        (RmService, Fate::LeaveRunning),
        (RmMainWindow, Fate::End),
        (RmOtherWindow, Fate::End),
        (RmConsole, Fate::End),
        (RmExplorer, Fate::End),
        (RmCritical, Fate::End),
        (RmUnknownApp, Fate::End),
        (RM_APP_TYPE(77), Fate::End),
    ];
    for (kind, unnamed) in kinds {
        let user = |pid| RM_PROCESS_INFO {
            Process: RM_UNIQUE_PROCESS {
                dwProcessId: pid,
                ..Default::default()
            },
            ApplicationType: kind,
            ..Default::default()
        };
        assert_eq!(FileUser::of(&user(1234)), FileUser::Process(kind), "{kind:?}");
        assert_eq!(FileUser::of(&user(1234)).fate(), unnamed, "{kind:?}");
        let service = named_service(user(1234), "WinDefend");
        assert_eq!(
            FileUser::of(&service),
            FileUser::Service,
            "{kind:?} with a service name"
        );
        assert_eq!(FileUser::Service.fate(), Fate::LeaveRunning);
        assert_eq!(FileUser::of(&user(4)), FileUser::System, "{kind:?}");
    }
    assert_eq!(FileUser::System.fate(), Fate::PassOver);
}

/// The Restart Manager keeps a process in its listing after it has exited, marked as stopped. The status is a bit mask.
#[skuld::test]
fn a_listed_process_marked_as_stopped_is_gone_whatever_it_was() {
    let stopped = |status: RM_APP_STATUS| RM_PROCESS_INFO {
        AppStatus: status.0 as u32,
        ..Default::default()
    };
    let masked = RM_APP_STATUS(RmStatusStoppedOther.0 | RmStatusShutdownMasked.0);
    for status in [RmStatusStopped, RmStatusStoppedOther, masked] {
        for (kind, service) in [(RmConsole, ""), (RmService, ""), (RmCritical, "WinDefend")] {
            let mut user = named_service(stopped(status), service);
            user.Process.dwProcessId = 1234;
            user.ApplicationType = kind;
            assert_eq!(FileUser::of(&user), FileUser::Stopped, "{status:?} {kind:?} {service}");
        }
    }
    assert_eq!(FileUser::Stopped.fate(), Fate::Gone);
    for status in [
        RmStatusUnknown,
        RmStatusRunning,
        RmStatusRestarted,
        RmStatusErrorOnStop,
        RmStatusShutdownMasked,
    ] {
        assert_eq!(FileUser::of(&stopped(status)).fate(), Fate::End, "{status:?}");
    }
}

// The pass over real processes ========================================================================================

/// The Restart Manager's answer, stated: these processes use the image. The echo children run this test binary, which
/// is the image.
///
/// A pass lists them three times at most: alive, then gone, then found gone already. A fourth listing is a pass that
/// does not end.
struct Listed {
    users: Vec<RM_PROCESS_INFO>,
    taken: Cell<u32>,
}

impl Listed {
    fn new(users: Vec<RM_PROCESS_INFO>) -> Self {
        Self {
            users,
            taken: Cell::new(0),
        }
    }
}

impl FileSession for Listed {
    fn register(&self, _: &Path) -> io::Result<()> {
        Ok(())
    }

    fn users(&self) -> io::Result<Vec<RM_PROCESS_INFO>> {
        self.taken.set(self.taken.get() + 1);
        assert!(self.taken.get() <= 3, "the pass does not end");
        Ok(self.users.clone())
    }
}

/// The Restart Manager's answer, stated once: the listing after it fails.
struct ListedOnce(Cell<Option<Vec<RM_PROCESS_INFO>>>);

impl FileSession for ListedOnce {
    fn register(&self, _: &Path) -> io::Result<()> {
        Ok(())
    }

    fn users(&self) -> io::Result<Vec<RM_PROCESS_INFO>> {
        self.0.take().ok_or_else(|| {
            Win32CallError {
                call: Win32Call::RmGetList,
                code: 5,
            }
            .into_io()
        })
    }
}

/// The Restart Manager's answers, stated in turn. There is none after the last.
struct ListedInTurn(RefCell<VecDeque<Vec<RM_PROCESS_INFO>>>);

impl FileSession for ListedInTurn {
    fn register(&self, _: &Path) -> io::Result<()> {
        Ok(())
    }

    fn users(&self) -> io::Result<Vec<RM_PROCESS_INFO>> {
        let listing = self.0.borrow_mut().pop_front();
        Ok(listing.expect("a listing taken after the last one stated"))
    }
}

/// A handle on `child` to read its exit by, with no wait.
fn exit_of(child: &EchoChild) -> OwnedHandle {
    // SAFETY: plain FFI call.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, child.pid()) }.expect("open the child");
    // SAFETY: `OpenProcess` returned a new handle this value now owns.
    unsafe { OwnedHandle::from_raw_handle(handle.0) }
}

fn users_from<L: FileSession>(listing: L) -> ImageUsers<L> {
    ImageUsers {
        listing,
        files: vec![
            open_image(&std::env::current_exe().expect("current_exe"))
                .expect("open the test binary")
                .1,
        ],
        services: Vec::new(),
        gone: Vec::new(),
    }
}

/// `children` as the Restart Manager lists a console process using the image.
fn entries(children: &[&EchoChild]) -> Vec<RM_PROCESS_INFO> {
    children
        .iter()
        .map(|child| {
            let stamp = Stamp::of_listed_process(child.pid())
                .expect("snapshot")
                .expect("the child is listed");
            RM_PROCESS_INFO {
                Process: RM_UNIQUE_PROCESS {
                    dwProcessId: child.pid(),
                    ProcessStartTime: FILETIME {
                        dwLowDateTime: stamp.created as u32,
                        dwHighDateTime: (stamp.created >> 32) as u32,
                    },
                },
                ApplicationType: RmConsole,
                ..Default::default()
            }
        })
        .collect()
}

/// A pass over processes it can tell and end counts every one that exited.
#[skuld::test]
fn a_pass_counts_every_process_it_ended() {
    let mut first = EchoChild::spawn();
    let mut second = EchoChild::spawn();

    let got = end_processes_listed_by(&mut users_from(Listed::new(entries(&[&first, &second]))), Vec::new());

    assert!(
        matches!(
            got,
            Ok(super::EndReport {
                exited: 2,
                ref services_left,
            }) if services_left.is_empty()
        ),
        "{got:?}"
    );
    assert!(!second.release_and_wait().success());
    assert!(!first.release_and_wait().success());
}

/// A service the Restart Manager lists as using the image is left running, and the report names it; the other
/// processes are ended.
#[skuld::test]
fn a_service_using_the_image_is_left_running_and_named() {
    let mut service = EchoChild::spawn();
    let mut running = EchoChild::spawn();
    let service_exit = exit_of(&service);
    let mut listing = entries(&[&service, &running]);
    listing[0].ApplicationType = RmService;

    let got = end_processes_listed_by(&mut users_from(Listed::new(listing)), Vec::new());

    assert!(
        !has_exited(&service_exit).expect("state read"),
        "the service was ended: {got:?}"
    );
    match got {
        Ok(report) => assert_eq!(report.services_left, [service.pid()], "{report:?}"),
        other => panic!("the pass failed: {other:?}"),
    }
    assert!(
        !running.release_and_wait().success(),
        "the process beside the service was not ended"
    );
    assert!(service.release_and_wait().success(), "the service was ended");
}

/// The Restart Manager lists a service once for each name it runs under, and keeps listing one that has stopped: the
/// report names each service left running once, and no stopped one.
#[skuld::test]
fn the_report_names_each_running_service_once_and_no_stopped_one() {
    let mut service = EchoChild::spawn();
    let mut stopped = EchoChild::spawn();
    let mut listing = entries(&[&service, &service, &stopped]);
    for (entry, name) in listing.iter_mut().zip(["First", "Second", "Stopped"]) {
        *entry = named_service(*entry, name);
    }
    listing[2].AppStatus = RmStatusStoppedOther.0 as u32;

    let got = end_processes_listed_by(&mut users_from(Listed::new(listing)), Vec::new());

    match got {
        Ok(report) => assert_eq!(report.services_left, [service.pid()], "{report:?}"),
        other => panic!("the pass failed: {other:?}"),
    }
    assert!(stopped.release_and_wait().success());
    assert!(service.release_and_wait().success(), "the service was ended");
}

/// The Restart Manager keeps listing a process after it has exited, marked as stopped, even one that could never be
/// opened: it is gone. It may have started another first, so the pass scans again, and ends the process the next listing
/// names.
#[skuld::test]
fn a_process_the_restart_manager_marks_as_stopped_is_gone_and_the_pass_scans_again() {
    // `stopped` is spawned last: a child holds the control sockets of those spawned before it.
    let mut later = EchoChild::spawn();
    let mut stopped = EchoChild::spawn();
    let stopped_pid = stopped.pid();
    let running_then = entries(&[&later]);
    let mut stopped_then = entries(&[&stopped]);
    stopped_then[0].AppStatus = RmStatusStoppedOther.0 as u32;
    set_process_dacl(&stopped, NO_ACCESS);
    // Held by `stopped`'s own handle, so the id still names the exited process, and opening it is still refused.
    assert!(stopped.release_and_wait().success());
    let with_both = [stopped_then.clone(), running_then].concat();
    let listings = VecDeque::from([stopped_then.clone(), with_both, stopped_then]);

    let got = util::dir::testing::as_unprivileged_thread(move || {
        // SAFETY: plain FFI call.
        let opened = unsafe { OpenProcess(IMAGE_HOLD_ACCESS, false, stopped_pid) };
        assert!(opened.is_err(), "precondition: this caller can open the exited process");
        end_processes_listed_by(&mut users_from(ListedInTurn(RefCell::new(listings))), Vec::new())
    });

    match got {
        Ok(report) => assert_eq!(report.exited, 1, "{report:?}"),
        other => panic!("an exited process failed the pass: {other:?}"),
    }
    assert!(
        !later.release_and_wait().success(),
        "the process the next listing named was not ended"
    );
}

/// The Restart Manager reports a service by its service name, whatever kind it gives it: Defender's `MsMpEng.exe` is
/// `RmCritical`, as is a service this caller may not shut down. Such a service is left running and named, never
/// probed, so one the pass may not open does not fail it.
#[skuld::test]
fn a_service_the_restart_manager_names_is_left_running_and_named_whatever_its_kind() {
    let mut service = EchoChild::spawn();
    let mut unopenable = EchoChild::spawn();
    let mut running = EchoChild::spawn();
    let (service_exit, unopenable_exit) = (exit_of(&service), exit_of(&unopenable));
    set_process_dacl(&unopenable, NO_ACCESS);
    let mut listing = entries(&[&service, &unopenable, &running]);
    for (entry, name) in listing.iter_mut().zip(["HoleTestService", "WinDefend"]) {
        entry.ApplicationType = RmCritical;
        *entry = named_service(*entry, name);
    }
    let (unopenable_pid, listing) = (unopenable.pid(), Listed::new(listing));

    let got = util::dir::testing::as_unprivileged_thread(move || {
        // SAFETY: plain FFI call.
        let opened = unsafe { OpenProcess(IMAGE_HOLD_ACCESS, false, unopenable_pid) };
        assert!(
            opened.is_err(),
            "precondition: this caller can still open the unopenable service"
        );
        end_processes_listed_by(&mut users_from(listing), Vec::new())
    });

    for exit in [&service_exit, &unopenable_exit] {
        assert!(!has_exited(exit).expect("state read"), "a service was ended: {got:?}");
    }
    match got {
        Ok(report) => assert_eq!(
            report,
            super::EndReport {
                exited: 1,
                services_left: vec![service.pid(), unopenable.pid()],
            }
        ),
        other => panic!("a named service failed the pass: {other:?}"),
    }
    // The later child first: a child holds the control sockets of those spawned before it.
    assert!(
        !running.release_and_wait().success(),
        "the process beside the services was not ended"
    );
    assert!(
        unopenable.release_and_wait().success(),
        "the unopenable service was ended"
    );
    assert!(service.release_and_wait().success(), "the service was ended");
}

// A process's access list binds only a caller without privileges: an elevated runner's debug privilege opens the
// process whatever the list says, and its backup privilege lists a folder that denies it. So each pass over such a
// process or folder runs on `util::dir::testing::as_unprivileged_thread`.

/// `SYNCHRONIZE | PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION` for everyone: what the scan opens a
/// process with, and not the right to end it.
const OPEN_BUT_NOT_END: &str = "D:(A;;0x101400;;;WD)";

/// No access for anyone but the owner's own `READ_CONTROL | WRITE_DAC`.
const NO_ACCESS: &str = "D:";

/// A process the Restart Manager lists that cannot be opened is not taken for a stranger's: the pass ends the rest,
/// then fails and names it. Each child exits 0 when released and 1 when ended.
#[skuld::test]
fn a_listed_process_that_cannot_be_opened_fails_the_pass_after_the_others_are_ended() {
    let mut refused = EchoChild::spawn();
    let mut running = EchoChild::spawn();
    set_process_dacl(&refused, NO_ACCESS);
    let (refused_pid, listing) = (refused.pid(), Listed::new(entries(&[&refused, &running])));

    let got = util::dir::testing::as_unprivileged_thread(move || {
        // SAFETY: plain FFI call.
        let opened = unsafe { OpenProcess(IMAGE_HOLD_ACCESS, false, refused_pid) };
        assert!(
            opened.is_err(),
            "precondition: this caller can still open the refused child"
        );
        end_processes_listed_by(&mut users_from(listing), Vec::new())
    });

    match got {
        Err(EndProcessesError::Unfinished(Unfinished {
            unprobed,
            refused: refusals,
            leftovers,
        })) => {
            assert!(refusals.is_empty(), "{refusals:?}");
            assert_eq!(
                unprobed,
                [Undetermined {
                    pid: refused.pid(),
                    code: Some(5)
                }]
            );
            assert!(leftovers.is_empty(), "{leftovers:?}");
        }
        other => panic!("the pass did not fail on the process it could not open: {other:?}"),
    }
    // The later child first: a child holds the control sockets of those spawned before it.
    assert!(
        !running.release_and_wait().success(),
        "the process the pass could open was not ended"
    );
    assert!(
        refused.release_and_wait().success(),
        "the process the pass could not open was ended"
    );
}

/// The Restart Manager names the kernel's System process (pid 4) as a user of a file the kernel holds, as one being
/// copied or renamed. The pass passes it over: it ends the rest, does not fail, and does not report pid 4 as a service
/// left running.
///
/// The test prints whether the caller may open pid 4. One that is not elevated may not, so a pass that opened pid 4 would
/// fail here. An elevated one may, even without privileges, and then only the outcome is checked.
#[skuld::test]
fn a_listing_that_names_the_system_process_leaves_the_pass_successful() {
    let mut running = EchoChild::spawn();
    let mut listing = entries(&[&running]);
    for kind in [RmUnknownApp, RmCritical, RmService, RmConsole] {
        listing.push(RM_PROCESS_INFO {
            Process: RM_UNIQUE_PROCESS {
                dwProcessId: 4,
                ProcessStartTime: FILETIME::default(),
            },
            ApplicationType: kind,
            ..Default::default()
        });
    }
    let listing = Listed::new(listing);

    let (may_open, got) = util::dir::testing::as_unprivileged_thread(move || {
        // SAFETY: plain FFI call.
        let opened = unsafe { OpenProcess(IMAGE_HOLD_ACCESS, false, 4) };
        // SAFETY: `OpenProcess` returned a new handle this value now owns.
        let opened = opened.map(|handle| unsafe { OwnedHandle::from_raw_handle(handle.0) });
        let got = end_processes_listed_by(&mut users_from(listing), Vec::new());
        (opened.is_ok(), got)
    });

    let case = if may_open {
        "the caller may open pid 4: only the outcome is checked"
    } else {
        "the caller may not open pid 4: a pass that opened it would fail"
    };
    eprintln!("{case}");
    match got {
        Ok(report) => assert_eq!(
            report,
            super::EndReport {
                exited: 1,
                services_left: Vec::new()
            },
            "{case}"
        ),
        other => panic!("the System process failed the pass ({case}): {other:?}"),
    }
    assert!(
        !running.release_and_wait().success(),
        "the process beside the System process was not ended"
    );
}

/// A process the pass may not end does not keep it from ending the ones after it, or from waiting until they have
/// exited; the refusal is reported with its process id once the pass is over.
#[skuld::test]
fn a_process_that_cannot_be_ended_is_reported_after_every_other_is_ended() {
    let mut refused = EchoChild::spawn();
    let mut running = EchoChild::spawn();
    let running_exit = exit_of(&running);
    set_process_dacl(&refused, OPEN_BUT_NOT_END);
    let (refused_pid, listing) = (refused.pid(), Listed::new(entries(&[&refused, &running])));

    let got = util::dir::testing::as_unprivileged_thread(move || {
        // SAFETY: plain FFI call.
        let opened = unsafe { OpenProcess(PROCESS_TERMINATE, false, refused_pid) };
        assert!(
            opened.is_err(),
            "precondition: this caller can still end the refused child"
        );
        end_processes_listed_by(&mut users_from(listing), Vec::new())
    });

    assert!(
        has_exited(&running_exit).expect("state read"),
        "the pass returned before the process it ended had exited: {got:?}"
    );
    match got {
        Err(EndProcessesError::Unfinished(Unfinished {
            unprobed,
            refused: refusals,
            leftovers,
        })) => {
            assert_eq!(unprobed, [], "every process was told");
            assert!(leftovers.is_empty(), "{leftovers:?}");
            match &refusals[..] {
                [refusal] => {
                    assert_eq!(refusal.pid, refused.pid());
                    let typed = win32_call_error(&refusal.error).expect("the failure is typed");
                    assert_eq!(
                        (typed.call, typed.code),
                        (Win32Call::OpenProcess, 5),
                        "{}",
                        refusal.error
                    );
                }
                other => panic!("the refusal is not the one reported: {other:?}"),
            }
        }
        other => panic!("the pass did not fail on the process it could not end: {other:?}"),
    }
    assert!(
        !running.release_and_wait().success(),
        "the process after the one that could not be ended was not ended"
    );
    assert!(
        refused.release_and_wait().success(),
        "the process that could not be ended was ended"
    );
}

/// A leftover an update renamed aside that is deleted before the pass asks about it is no failure: the pass goes on
/// with the image.
#[skuld::test]
fn a_leftover_deleted_before_it_is_asked_about_is_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("parked.exe");
    std::fs::write(&image, b"image").unwrap();
    let gone = crate::cutover::os::windows::old_name(&image, "0.0.1");
    let (folder, file) = open_image(&image).expect("open the image");

    let got = super::end_processes_using(
        &image,
        &folder,
        file,
        Leftovers {
            names: vec![gone.file_name().unwrap().to_os_string()],
            failures: Vec::new(),
        },
    );

    assert!(
        matches!(got, Ok(super::EndReport { exited: 0, .. })),
        "a deleted leftover failed the pass: {got:?}"
    );
}

/// A leftover that cannot be opened, though it exists, does not keep the pass from ending the processes running the
/// image: the failure is reported once they are ended.
#[skuld::test]
fn a_leftover_that_cannot_be_opened_is_reported_after_the_image_s_processes_are_ended() {
    use std::os::windows::fs::OpenOptionsExt;

    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("parked.exe");
    std::fs::copy(std::env::current_exe().expect("current_exe"), &image).unwrap();
    let mut running = EchoChild::spawn_from(&image);
    let unopenable = dir.path().join("parked.exe.old-0.0.1");
    // Shared with no other open: the pass's open of it is refused (`ERROR_SHARING_VIOLATION`).
    let _exclusive = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(&unopenable)
        .unwrap();

    let (folder, file) = open_image(&image).expect("open the image");

    let got = super::end_processes_using(
        &image,
        &folder,
        file,
        Leftovers {
            names: vec![unopenable.file_name().unwrap().to_os_string()],
            failures: Vec::new(),
        },
    );

    assert!(
        !running.release_and_wait().success(),
        "the process running the image was not ended: {got:?}"
    );
    match got {
        Err(EndProcessesError::Unfinished(Unfinished {
            unprobed,
            refused,
            leftovers,
        })) => {
            assert!(refused.is_empty(), "{refused:?}");
            assert_eq!(unprobed, []);
            match &leftovers[..] {
                [LeftoverFailure::Open { file, error }] => {
                    assert_eq!(file, "parked.exe.old-0.0.1");
                    assert_eq!(util::error::raw_os_error(error), Some(32), "{error}");
                }
                other => panic!("the leftover's failure is not the one reported: {other:?}"),
            }
        }
        other => panic!("the leftover's failure was not reported after the pass: {other:?}"),
    }
}

/// A folder of leftovers that cannot be listed does not keep the pass from ending the processes running the image:
/// the failure is reported once they are ended.
#[skuld::test]
fn a_folder_that_cannot_be_listed_is_reported_after_the_image_s_processes_are_ended() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("parked.exe");
    std::fs::copy(std::env::current_exe().expect("current_exe"), &image).unwrap();
    let mut running = EchoChild::spawn_from(&image);
    let locked = dir.path().join("locked");
    std::fs::create_dir(&locked).unwrap();
    let _denied = util::dir::testing::Denied::listing(&locked);

    let (folder, file) = open_image(&image).expect("open the image");

    let got = util::dir::testing::as_unprivileged_thread(|| {
        let listed = util::dir::ReadDir::open(&locked).expect("open the folder that cannot be listed");
        super::end_processes_using(&image, &folder, file, leftovers_in(&listed, "parked.exe".as_ref()))
    });

    assert!(
        !running.release_and_wait().success(),
        "the process running the image was not ended: {got:?}"
    );
    match got {
        Err(EndProcessesError::Unfinished(Unfinished {
            unprobed,
            refused,
            leftovers,
        })) => {
            assert!(refused.is_empty(), "{refused:?}");
            assert_eq!(unprobed, []);
            match &leftovers[..] {
                [LeftoverFailure::List(error)] => assert_eq!(util::error::raw_os_error(error), Some(5), "{error}"),
                other => panic!("the listing's failure is not the one reported: {other:?}"),
            }
        }
        other => panic!("the listing's failure was not reported after the pass: {other:?}"),
    }
}

/// The Restart Manager's answer, stated: it cannot be asked about `refused`, and `listed` use the files it was asked
/// about. `asked` is every file it was asked about, in order.
struct RefusesOne {
    refused: PathBuf,
    listed: Listed,
    asked: Rc<RefCell<Vec<PathBuf>>>,
}

impl FileSession for RefusesOne {
    fn register(&self, file: &Path) -> io::Result<()> {
        self.asked.borrow_mut().push(file.to_path_buf());
        if file != self.refused {
            return Ok(());
        }
        Err(Win32CallError {
            call: Win32Call::RmRegisterResources,
            code: 87,
        }
        .into_io())
    }

    fn users(&self) -> io::Result<Vec<RM_PROCESS_INFO>> {
        self.listed.users()
    }
}

/// A leftover the Restart Manager cannot be asked about does not keep the pass from asking about the others or from
/// ending the processes running the image: the failure is reported once they are ended.
#[skuld::test]
fn a_leftover_the_restart_manager_cannot_be_asked_about_is_reported_after_the_image_s_processes_are_ended() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("parked.exe");
    std::fs::copy(std::env::current_exe().expect("current_exe"), &image).unwrap();
    let mut running = EchoChild::spawn_from(&image);
    let refused = dir.path().join("parked.exe.old-0.0.1");
    let after = dir.path().join("parked.exe.old-0.0.2");
    for leftover in [&refused, &after] {
        std::fs::write(leftover, b"leftover").unwrap();
    }
    let asked = Rc::new(RefCell::new(Vec::new()));
    let session = RefusesOne {
        refused: refused.clone(),
        listed: Listed::new(entries(&[&running])),
        asked: Rc::clone(&asked),
    };

    let (folder, file) = open_image(&image).expect("open the image");

    let got = end_processes_asking(
        session,
        &image,
        &folder,
        file,
        Leftovers {
            names: [&refused, &after]
                .map(|leftover| leftover.file_name().unwrap().to_os_string())
                .into(),
            failures: Vec::new(),
        },
    );

    assert!(
        !running.release_and_wait().success(),
        "the process running the image was not ended: {got:?}"
    );
    assert_eq!(
        *asked.borrow(),
        [image, refused, after],
        "the session was not asked about the image and every leftover"
    );
    match got {
        Err(EndProcessesError::Unfinished(Unfinished {
            unprobed,
            refused,
            leftovers,
        })) => {
            assert!(refused.is_empty(), "{refused:?}");
            assert_eq!(unprobed, []);
            match &leftovers[..] {
                [LeftoverFailure::Register { file, error }] => {
                    assert_eq!(file, "parked.exe.old-0.0.1");
                    let typed = win32_call_error(error).expect("the failure is typed");
                    assert_eq!(
                        (typed.call, typed.code),
                        (Win32Call::RmRegisterResources, 87),
                        "{error}"
                    );
                }
                other => panic!("the leftover's failure is not the one reported: {other:?}"),
            }
        }
        other => panic!("the leftover's failure was not reported after the pass: {other:?}"),
    }
}

#[skuld::test]
fn a_pass_that_cannot_end_one_process_and_cannot_tell_another_reports_both() {
    let mut cannot_end = EchoChild::spawn();
    let mut cannot_tell = EchoChild::spawn();
    let mut running = EchoChild::spawn();
    set_process_dacl(&cannot_end, OPEN_BUT_NOT_END);
    set_process_dacl(&cannot_tell, NO_ACCESS);
    let listing = Listed::new(entries(&[&cannot_end, &cannot_tell, &running]));

    let got = util::dir::testing::as_unprivileged_thread(move || {
        end_processes_listed_by(&mut users_from(listing), Vec::new())
    });

    match got {
        Err(EndProcessesError::Unfinished(Unfinished { unprobed, refused, .. })) => {
            assert_eq!(
                refused.iter().map(|refusal| refusal.pid).collect::<Vec<_>>(),
                [cannot_end.pid()]
            );
            assert_eq!(
                unprobed,
                [Undetermined {
                    pid: cannot_tell.pid(),
                    code: Some(5)
                }]
            );
        }
        other => panic!("the pass did not report both processes it left: {other:?}"),
    }
    assert!(
        !running.release_and_wait().success(),
        "the process the pass could end was not ended"
    );
    assert!(cannot_tell.release_and_wait().success());
    assert!(cannot_end.release_and_wait().success());
}

/// Which file a process runs is asked of the process: one opened with too little to answer is not taken for one that
/// runs another file.
#[skuld::test]
fn a_process_that_cannot_be_asked_which_file_it_runs_is_not_told() {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};

    let mut child = EchoChild::spawn();
    let (_, image) = open_image(&std::env::current_exe().expect("current_exe")).expect("open the test binary");
    let other = tempfile::NamedTempFile::new().unwrap();
    let (_, other) = open_image(other.path()).expect("open another file");
    let process = |access| {
        // SAFETY: plain FFI call.
        let handle = unsafe { OpenProcess(access, false, child.pid()) }.expect("open the child");
        // SAFETY: `OpenProcess` returned a new handle this value now owns.
        unsafe { OwnedHandle::from_raw_handle(handle.0) }
    };
    let held = process(IMAGE_QUERY_ACCESS);
    let limited = process(IMAGE_HOLD_ACCESS);

    assert!(
        runs(&held, &image).expect("ask"),
        "the child does not run the test binary"
    );
    assert!(!runs(&held, &other).expect("ask"), "the child runs a file it never ran");
    let error = runs(&limited, &image).expect_err("a handle without the query right is refused");
    let typed = win32_call_error(&error).expect("the failure is typed");
    assert_eq!(
        (typed.call, typed.code),
        (Win32Call::NtQueryInformationProcess, 5),
        "{error}"
    );
    assert!(child.release_and_wait().success());
}

/// A process the pass may not end does not stop it: it waits out what it ended, scans again, and ends a process the
/// next listing names, before it reports the refusal.
#[skuld::test]
fn a_process_that_cannot_be_ended_does_not_keep_the_pass_from_scanning_again() {
    let mut refused = EchoChild::spawn();
    let mut first = EchoChild::spawn();
    let mut later = EchoChild::spawn();
    let later_exit = exit_of(&later);
    set_process_dacl(&refused, OPEN_BUT_NOT_END);
    let listings = VecDeque::from([
        entries(&[&refused, &first]),
        entries(&[&refused, &later]),
        entries(&[&refused]),
    ]);

    let got = util::dir::testing::as_unprivileged_thread(move || {
        end_processes_listed_by(&mut users_from(ListedInTurn(RefCell::new(listings))), Vec::new())
    });

    assert!(
        has_exited(&later_exit).expect("state read"),
        "the process the next listing named is still alive: {got:?}"
    );
    match got {
        Err(EndProcessesError::Unfinished(Unfinished { refused: refusals, .. })) => assert_eq!(
            refusals.iter().map(|refusal| refusal.pid).collect::<Vec<_>>(),
            [refused.pid()]
        ),
        other => panic!("the pass did not report the process it could not end: {other:?}"),
    }
    assert!(!later.release_and_wait().success());
    assert!(!first.release_and_wait().success());
    assert!(
        refused.release_and_wait().success(),
        "the process that could not be ended was ended"
    );
}

/// The Restart Manager's answers, stated: `listing` uses the image. The process in `exits` then exits on its own as the
/// next listing is taken, which names nothing; nor does the one after it, the last.
struct ExitsBeforeTheNextListing {
    listing: Cell<Option<Vec<RM_PROCESS_INFO>>>,
    exits: RefCell<Option<EchoChild>>,
    last: Cell<Option<Vec<RM_PROCESS_INFO>>>,
}

impl FileSession for ExitsBeforeTheNextListing {
    fn register(&self, _: &Path) -> io::Result<()> {
        Ok(())
    }

    fn users(&self) -> io::Result<Vec<RM_PROCESS_INFO>> {
        if let Some(listing) = self.listing.take() {
            return Ok(listing);
        }
        if let Some(mut child) = self.exits.borrow_mut().take() {
            assert!(child.release_and_wait().success(), "the refused process was ended");
            return Ok(Vec::new());
        }
        Ok(self.last.take().expect("a listing taken after the last one stated"))
    }
}

/// A process that refused its end and then exited on its own before the pass is over is no refusal: nothing of it is
/// left, and the pass succeeds.
#[skuld::test]
fn a_process_that_refused_its_end_and_then_exited_is_not_reported() {
    let refused = EchoChild::spawn();
    let mut running = EchoChild::spawn();
    set_process_dacl(&refused, OPEN_BUT_NOT_END);
    let refused_pid = refused.pid();
    let session = ExitsBeforeTheNextListing {
        listing: Cell::new(Some(entries(&[&refused, &running]))),
        exits: RefCell::new(Some(refused)),
        last: Cell::new(Some(Vec::new())),
    };

    let got = util::dir::testing::as_unprivileged_thread(move || {
        // SAFETY: plain FFI call.
        let opened = unsafe { OpenProcess(PROCESS_TERMINATE, false, refused_pid) };
        assert!(
            opened.is_err(),
            "precondition: this caller can still end the refused child"
        );
        end_processes_listed_by(&mut users_from(session), Vec::new())
    });

    assert!(
        matches!(got, Ok(super::EndReport { exited: 1, .. })),
        "a refused process that had exited by the end of the pass was reported: {got:?}"
    );
    assert!(
        !running.release_and_wait().success(),
        "the process beside it was not ended"
    );
}

/// A scan that fails after one that could not tell a process still reports that process.
#[skuld::test]
fn a_failed_scan_reports_the_processes_the_scan_before_it_could_not_tell() {
    let mut cannot_tell = EchoChild::spawn();
    let mut running = EchoChild::spawn();
    set_process_dacl(&cannot_tell, NO_ACCESS);
    let listed = entries(&[&cannot_tell, &running]);

    let got = util::dir::testing::as_unprivileged_thread(move || {
        end_processes_listed_by(&mut users_from(ListedOnce(Cell::new(Some(listed)))), Vec::new())
    });

    match got {
        Err(EndProcessesError::Scan { error, left }) => {
            let typed = win32_call_error(&error).expect("the failure is typed");
            assert_eq!((typed.call, typed.code), (Win32Call::RmGetList, 5), "{error}");
            assert_eq!(
                left.unprobed,
                [Undetermined {
                    pid: cannot_tell.pid(),
                    code: Some(5)
                }],
                "the process the pass could not tell is not reported"
            );
        }
        other => panic!("the pass did not fail on the failed scan: {other:?}"),
    }
    assert!(
        !running.release_and_wait().success(),
        "the process the pass could end was not ended"
    );
    assert!(cannot_tell.release_and_wait().success());
}

/// A process the Restart Manager listed that has exited by its probe is gone, not a process running another file:
/// the image it ran no longer answers for it (`STATUS_UNSUCCESSFUL`).
#[skuld::test]
fn a_listed_process_that_has_exited_is_gone() {
    use crate::service_scm::scan::{ListedProcess, ProcessEnumerator};

    let mut child = EchoChild::spawn();
    let listed = entries(&[&child])[0].Process;
    // Held, so the id names the exited process at the probe.
    let _exit = exit_of(&child);
    assert!(child.release_and_wait().success());
    let mut users = users_from(Listed::new(Vec::new()));

    let got = users.open(ListedProcess {
        pid: listed.dwProcessId,
        created: (u64::from(listed.ProcessStartTime.dwHighDateTime) << 32)
            | u64::from(listed.ProcessStartTime.dwLowDateTime),
    });

    assert!(
        matches!(got, Ok(super::Opened::NoSuchProcess)),
        "a process that has exited is not gone: {got:?}"
    );
}

/// A listed process that has exited by its probe may have started another first: the pass scans again, and ends the
/// process the next listing names.
#[skuld::test]
fn a_listed_process_that_has_exited_makes_the_pass_scan_again() {
    // `exited` is spawned last: a child holds the control sockets of those spawned before it.
    let mut later = EchoChild::spawn();
    let mut exited = EchoChild::spawn();
    let listings = VecDeque::from([entries(&[&exited]), entries(&[&later]), Vec::new()]);
    // Held, so the id names the exited process at the probe.
    let _exited_held = exit_of(&exited);
    let later_exit = exit_of(&later);
    assert!(exited.release_and_wait().success());

    let got = end_processes_listed_by(&mut users_from(ListedInTurn(RefCell::new(listings))), Vec::new());

    assert!(
        has_exited(&later_exit).expect("state read"),
        "the process the next listing named is still alive: {got:?}"
    );
    assert!(
        !later.release_and_wait().success(),
        "the process the next listing named was not ended"
    );
}

/// The kernel stops naming the image of a process partway through its exit. So a process whose exit has begun, and that
/// no longer answers for an image, may be one of those wanted: the pass waits until it has exited, then scans again. It
/// does not end it, and does not count it.
///
/// The child is held before its exit completes. It is asked about a file it does not run, which the kernel answers as it
/// answers for the dropped image.
#[skuld::test]
fn a_process_whose_exit_has_begun_is_waited_out_and_the_pass_scans_again() {
    let mut exiting = EchoChild::spawn();
    let listing = entries(&[&exiting]);
    let other = tempfile::NamedTempFile::new().unwrap();
    let mut users = ImageUsers {
        files: vec![open_image(other.path()).expect("open another file").1],
        ..users_from(Listed::new(listing))
    };
    let mut pass = ImageSurvivors {
        users: &mut users,
        processes: HeldProcesses::default(),
        undetermined: Vec::new(),
    };
    let hold = exiting.terminate_and_hold_exit();
    assert!(!exiting.is_signalled(), "precondition: the child has not exited yet");

    let while_exiting = pass.hold_scanned().expect("scan");
    assert_eq!(while_exiting, ScanFinding::Alive, "the pass does not wait for it");

    drop(hold);
    pass.await_exits().expect("wait");
    assert!(
        exiting.is_signalled(),
        "the wait returned before the process had exited"
    );
    assert_eq!(
        pass.hold_scanned().expect("scan"),
        ScanFinding::Vanished,
        "no scan follows its exit"
    );
    assert_eq!(pass.hold_scanned().expect("scan"), ScanFinding::Nothing);
    assert!(pass.take_refusals().is_empty());
    assert_eq!(
        (pass.processes.held(), pass.processes.proven()),
        (1, 0),
        "a process that could not be told was counted"
    );
}

/// A process the pass holds but may not ask which file it runs is not told, unless it is protected: no Hole process is,
/// so a protected one runs another file. Where its protection cannot be read either, the refusal stands.
#[skuld::test]
fn a_process_that_may_not_be_asked_is_told_only_by_its_protection() {
    let refused = || {
        Win32CallError {
            call: Win32Call::OpenProcess,
            code: 5,
        }
        .into_io_unlogged()
    };

    let got = answer_when_refused(1234, refused(), Ok(true));
    assert!(matches!(got, ImageAnswer::Protected), "a protected process: {got:?}");
    for protected in [Ok(false), Err(io::Error::other("no protection level"))] {
        match answer_when_refused(1234, refused(), protected) {
            ImageAnswer::Unasked(error) => {
                let typed = win32_call_error(&error).expect("the refusal is typed");
                assert_eq!((typed.call, typed.code), (Win32Call::OpenProcess, 5), "{error}");
            }
            other => panic!("a process that is not told: {other:?}"),
        }
    }
}

/// A process that no longer answers for an image, or could not be asked, is told by how far its exit has got. Only one
/// that is still alive runs another file, or leaves the failure standing.
#[skuld::test]
fn a_process_that_does_not_answer_for_an_image_is_told_by_its_exit() {
    use Membership::{Exited, Exiting, NotWanted, Wanted};

    let told = |answer: fn() -> ImageAnswer| {
        [ExitState::Alive, ExitState::Exiting, ExitState::Exited]
            .map(|exit| answer().membership(|| Ok(exit)).map_err(|error| error.to_string()))
    };
    let unasked = || ImageAnswer::Unasked(io::Error::other("unasked"));

    assert_eq!(told(|| ImageAnswer::Runs), [Ok(Wanted), Ok(Wanted), Ok(Wanted)]);
    assert_eq!(
        told(|| ImageAnswer::Protected),
        [Ok(NotWanted), Ok(NotWanted), Ok(NotWanted)]
    );
    assert_eq!(told(|| ImageAnswer::RunsNone), [Ok(NotWanted), Ok(Exiting), Ok(Exited)]);
    assert_eq!(told(unasked), [Err("unasked".into()), Ok(Exiting), Ok(Exited)]);

    let unread = || Err(io::Error::other("unread"));
    let error = ImageAnswer::RunsNone.membership(unread).expect_err("nothing tells it");
    assert_eq!(error.to_string(), "unread");
    let error = unasked().membership(unread).expect_err("nothing tells it");
    assert_eq!(error.to_string(), "unasked", "the first failure is the one reported");
}

/// How far a process's exit has got is read from the process, through the hold's own handle.
#[skuld::test]
fn the_exit_of_a_process_is_read_as_it_goes() {
    let mut child = EchoChild::spawn();
    // SAFETY: plain FFI call.
    let handle = unsafe { OpenProcess(IMAGE_HOLD_ACCESS, false, child.pid()) }.expect("open the child");
    // SAFETY: `OpenProcess` returned a new handle this value now owns.
    let held = unsafe { OwnedHandle::from_raw_handle(handle.0) };

    assert_eq!(ExitState::of(&held).expect("state read"), ExitState::Alive);
    let hold = child.terminate_and_hold_exit();
    assert_eq!(ExitState::of(&held).expect("state read"), ExitState::Exiting);
    drop(hold);
    child.release_and_wait();
    assert_eq!(ExitState::of(&held).expect("state read"), ExitState::Exited);
}

/// The protection of a process is read through the hold's own handle, and a process this test started has none.
#[skuld::test]
fn a_process_this_test_started_is_not_protected() {
    let mut child = EchoChild::spawn();
    // SAFETY: plain FFI call.
    let handle = unsafe { OpenProcess(IMAGE_HOLD_ACCESS, false, child.pid()) }.expect("open the child");
    // SAFETY: `OpenProcess` returned a new handle this value now owns.
    let held = unsafe { OwnedHandle::from_raw_handle(handle.0) };

    assert!(!is_protected(&held).expect("read the protection level"));
    assert!(child.release_and_wait().success());
}

/// `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION` for everyone: what the pass holds a process with, and not the
/// right to ask which file it runs, as a protected process answers.
const HELD_BUT_NOT_ASKED: &str = "D:(A;;0x101000;;;WD)";

/// A process the pass can hold but may not ask which file it runs, and that is not protected, is not told: the pass
/// ends the rest, then fails and names it.
#[skuld::test]
fn a_process_that_can_be_held_but_not_asked_is_not_told() {
    let mut cannot_ask = EchoChild::spawn();
    let mut running = EchoChild::spawn();
    set_process_dacl(&cannot_ask, HELD_BUT_NOT_ASKED);
    let (cannot_ask_pid, listing) = (cannot_ask.pid(), Listed::new(entries(&[&cannot_ask, &running])));

    let got = util::dir::testing::as_unprivileged_thread(move || {
        // SAFETY: plain FFI calls.
        let (held, asked) = unsafe {
            (
                OpenProcess(IMAGE_HOLD_ACCESS, false, cannot_ask_pid),
                OpenProcess(IMAGE_QUERY_ACCESS, false, cannot_ask_pid),
            )
        };
        let (could_hold, could_ask) = (held.is_ok(), asked.is_ok());
        for handle in [held, asked].into_iter().flatten() {
            // SAFETY: `OpenProcess` returned a new handle this value now owns.
            drop(unsafe { OwnedHandle::from_raw_handle(handle.0) });
        }
        assert!(
            could_hold && !could_ask,
            "precondition: this caller can hold the child and not ask it"
        );
        end_processes_listed_by(&mut users_from(listing), Vec::new())
    });

    match got {
        Err(EndProcessesError::Unfinished(Unfinished { unprobed, refused, .. })) => {
            assert!(refused.is_empty(), "{refused:?}");
            assert_eq!(
                unprobed,
                [Undetermined {
                    pid: cannot_ask.pid(),
                    code: Some(5)
                }]
            );
        }
        other => panic!("the pass did not fail on the process it could not ask: {other:?}"),
    }
    assert!(
        !running.release_and_wait().success(),
        "the process the pass could ask was not ended"
    );
    assert!(
        cannot_ask.release_and_wait().success(),
        "the process the pass could not ask was ended"
    );
}

/// A failure is printed once: as the message's cause or as the error's source, not both.
#[skuld::test]
fn a_failed_pass_prints_its_cause_once() {
    let error = EndProcessesError::Scan {
        error: io::Error::other("the cause"),
        left: Unfinished::default(),
    };

    let mut printed = error.to_string();
    let mut source = std::error::Error::source(&error);
    while let Some(cause) = source {
        printed.push_str(&format!("; {cause}"));
        source = cause.source();
    }

    assert_eq!(printed.matches("the cause").count(), 1, "{printed}");
}
