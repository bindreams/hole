use std::ffi::OsString;
use std::io;
use std::path::Path;

use windows::Win32::Foundation::FILETIME;
use windows::Win32::System::RestartManager::{
    RmConsole, RmCritical, RmExplorer, RmMainWindow, RmOtherWindow, RmService, RmUnknownApp, RM_APP_TYPE,
    RM_PROCESS_INFO, RM_UNIQUE_PROCESS,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE};

use super::{end_processes_listed_by, is_ended, EndProcessesError, FileUsers, ImageNames, ImageUsers};
use crate::disable_record::Stamp;
use crate::platform::os::process_access::RETIREMENT_HOLD_ACCESS;
use crate::service_scm::call_error::{win32_call_error, Win32Call};
use crate::service_scm::scan::Undetermined;
use crate::test_support::dacl::set_process_dacl;
use crate::test_support::reap_child::EchoChild;

#[skuld::test]
fn a_process_is_the_images_by_the_last_component_of_its_image_path() {
    let names = ImageNames(vec![
        OsString::from("hole.exe"),
        OsString::from("HOLE~1.EXE"),
        OsString::from("hole.exe.old-0.7.1"),
    ]);
    let table = [
        (r"C:\Program Files\hole\bin\hole.exe", true),
        (r"C:\PROGRA~1\hole\bin\HOLE.EXE", true),
        (r"C:\PROGRA~1\hole\bin\HOLE~1.EXE", true),
        (r"C:\Program Files\hole\bin\hole.exe.old-0.7.1", true),
        (r"C:\Program Files\hole\bin\hole.exe.old-0.6.0", false),
        (r"C:\Windows\explorer.exe", false),
        (r"C:\Program Files\hole\bin\xhole.exe", false),
        (r"C:\Program Files\hole\bin", false),
        (r"C:\", false),
    ];
    for (image, named) in table {
        assert_eq!(names.name_the_image(Path::new(image)), named, "{image}");
    }
}

#[skuld::test]
fn a_service_is_the_only_kind_left_running() {
    let table = [
        (RmService, false),
        (RmMainWindow, true),
        (RmOtherWindow, true),
        (RmConsole, true),
        (RmExplorer, true),
        (RmCritical, true),
        (RmUnknownApp, true),
        (RM_APP_TYPE(77), true),
    ];
    for (kind, ended) in table {
        assert_eq!(is_ended(kind), ended, "{kind:?}");
    }
}

// The pass over real processes ========================================================================================

/// The Restart Manager's answer, stated: these processes use the image. The echo children run this test binary, so
/// their image has its name.
struct Listed(Vec<RM_PROCESS_INFO>);

impl FileUsers for Listed {
    fn users(&self) -> io::Result<Vec<RM_PROCESS_INFO>> {
        Ok(self.0.clone())
    }
}

/// `children`, listed as the Restart Manager lists a console process using the image.
fn listed(children: &[&EchoChild]) -> ImageUsers<Listed> {
    let entries = children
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
        .collect();
    ImageUsers {
        listing: Listed(entries),
        names: ImageNames::of(&[std::env::current_exe().expect("current_exe")]).expect("the test binary's names"),
        services: Vec::new(),
    }
}

/// `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION` for everyone: what the scan opens a process with, and not the
/// right to end it.
const OPEN_BUT_NOT_END: &str = "D:(A;;0x101000;;;WD)";
/// No access for anyone but the owner's own `READ_CONTROL | WRITE_DAC`.
const NO_ACCESS: &str = "D:";

/// A process the Restart Manager lists that cannot be opened is not taken for a stranger's: the pass ends the rest,
/// then fails and names it. Each child exits 0 when released and 1 when ended.
#[skuld::test]
fn a_listed_process_that_cannot_be_opened_fails_the_pass_after_the_others_are_ended() {
    let mut refused = EchoChild::spawn();
    let mut running = EchoChild::spawn();
    set_process_dacl(&refused, NO_ACCESS);
    // SAFETY: plain FFI call.
    let opened = unsafe { OpenProcess(RETIREMENT_HOLD_ACCESS, false, refused.pid()) };
    assert!(
        opened.is_err(),
        "precondition: this caller can still open the refused child"
    );

    let got = end_processes_listed_by(&mut listed(&[&refused, &running]));

    match got {
        Err(EndProcessesError::Unprobed(found)) => assert_eq!(
            found,
            [Undetermined {
                pid: refused.pid(),
                code: Some(5)
            }]
        ),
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

/// A process the pass may not end does not keep it from ending the ones after it; the failure is reported once all
/// were tried.
#[skuld::test]
fn a_process_that_cannot_be_ended_is_reported_after_every_other_is_ended() {
    let mut refused = EchoChild::spawn();
    let mut running = EchoChild::spawn();
    set_process_dacl(&refused, OPEN_BUT_NOT_END);
    // SAFETY: plain FFI call.
    let opened = unsafe { OpenProcess(PROCESS_TERMINATE, false, refused.pid()) };
    assert!(
        opened.is_err(),
        "precondition: this caller can still end the refused child"
    );

    let got = end_processes_listed_by(&mut listed(&[&refused, &running]));

    match got {
        Err(EndProcessesError::Exit(error)) => {
            let typed = win32_call_error(&error).expect("the failure is typed");
            assert_eq!((typed.call, typed.code), (Win32Call::OpenProcess, 5), "{error}");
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
