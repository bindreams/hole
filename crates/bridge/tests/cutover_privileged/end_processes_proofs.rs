//! The uninstall's pass over an image's processes (`platform::os::end_processes_running`), against a real service.

use std::path::Path;

use hole_bridge::cutover::os::windows::WindowsCutoverOs;
use hole_bridge::cutover::os::CutoverOs;
use hole_bridge::platform::os::process_access::RETIREMENT_HOLD_ACCESS;
use hole_bridge::platform::os::{end_processes_running, EndFailure, EndProcessesError, EndReport, EXIT_LIMIT};
use windows::core::HRESULT;
use windows::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows::Win32::System::Threading::{PROCESS_QUERY_INFORMATION, PROCESS_WRITE_DAC};

use super::{dacl, scm_probe, sid_probe, ProvisionedService, GLOBAL_NET_STATE, TUN};

/// A process of the service that runs the image is left running, and the report names it.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn cutover_global_net_state_end_processes_leaves_the_service_running_and_names_its_process() {
    leaves_the_service_running_and_names_its_process(|image, _| end_processes_running(image, EXIT_LIMIT));
}

/// So is one that may be held and not asked which file it runs: its token says that it is the service's.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn cutover_global_net_state_end_processes_leaves_a_service_that_cannot_be_asked_running_and_names_its_process() {
    leaves_the_service_running_and_names_its_process(|image, pid| {
        assert_eq!(sid_probe::enable_se_debug(), "enabled", "SeDebugPrivilege");
        dacl::set_object_dacl(
            &scm_probe::open_process(pid, PROCESS_WRITE_DAC).expect("open the service's process to set its DACL"),
            dacl::HELD_BUT_NOT_ASKED,
        );
        // The privilege opens the process whatever its DACL says, so the pass runs without it.
        util::dir::testing::as_unprivileged_thread(|| {
            scm_probe::open_process(pid, RETIREMENT_HOLD_ACCESS)
                .expect("precondition: the service's process can be held");
            let refused = scm_probe::open_process(pid, PROCESS_QUERY_INFORMATION)
                .expect_err("precondition: the service's process cannot be asked which file it runs");
            assert_eq!(refused.code(), HRESULT::from_win32(ERROR_ACCESS_DENIED.0), "{refused}");
            end_processes_running(image, EXIT_LIMIT)
        })
    });
}

/// `pass`, given the image a running service runs and the id of its process, leaves it running and names it.
fn leaves_the_service_running_and_names_its_process(
    pass: impl FnOnce(&Path, u32) -> Result<EndReport, EndProcessesError>,
) {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("hole.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_test_service"), &image).expect("copy the helper");
    let _service = ProvisionedService::install(&image);
    let mut os = WindowsCutoverOs {
        images: vec![],
        target_version: semver::Version::new(9, 9, 9),
    };
    CutoverOs::start_service_wait_running(&mut os).expect("bring the service up");
    let pid = scm_probe::service_process_id();

    let got = pass(&image, pid);

    assert_eq!(scm_probe::service_process_id(), pid, "the service was ended: {got:?}");
    let report = match got {
        Ok(report) => report,
        // A failure on another process of the machine is not this test's, nor is a list that shows something new after
        // the limit.
        Err(EndProcessesError::Unfinished { report, failures }) => {
            for failure in failures {
                match failure {
                    EndFailure::Process { pid: other, .. } if other != pid => {}
                    EndFailure::NotSettled => {}
                    failure => panic!("{failure}"),
                }
            }
            report
        }
        Err(error) => panic!("{error}"),
    };
    assert_eq!(
        report,
        EndReport {
            exited: 0,
            services_left: vec![pid],
        }
    );
}
