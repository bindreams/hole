//! The uninstall's pass over an image's processes (`platform::os::end_processes_running`), against a real service.

use std::path::Path;

use hole_bridge::cutover::os::windows::WindowsCutoverOs;
use hole_bridge::cutover::os::CutoverOs;
use hole_bridge::platform::os::{end_processes_running, EndFailure, EndProcessesError, EndReport, EXIT_LIMIT};

use super::{scm_probe, ProvisionedService, GLOBAL_NET_STATE, TUN};

/// A process of the service that runs the image is left running, and the report names it.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn cutover_global_net_state_end_processes_leaves_the_service_running_and_names_its_process() {
    assert_left_running(ProvisionedService::install);
}

/// So is one whose token carries no service SID: the SCM names it.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn cutover_global_net_state_end_processes_leaves_a_service_without_the_sid_running_and_names_its_process() {
    assert_left_running(ProvisionedService::install_without_sid);
}

/// A pass leaves the service running that `install` registers, and names its process.
fn assert_left_running(install: impl FnOnce(&Path) -> ProvisionedService) {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("hole.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_test_service"), &image).expect("copy the helper");
    let _service = install(&image);
    let mut os = WindowsCutoverOs {
        images: vec![],
        target_version: "test".into(),
    };
    CutoverOs::start_service_wait_running(&mut os).expect("bring the service up");
    let pid = scm_probe::service_process_id();

    let got = end_processes_running(&image, EXIT_LIMIT);

    assert_eq!(scm_probe::service_process_id(), pid, "the service was ended: {got:?}");
    match got {
        Ok(report) => assert_eq!(
            report,
            EndReport {
                exited: 0,
                services_left: vec![pid],
            }
        ),
        // A failure on another process of the machine is not this test's.
        Err(EndProcessesError::Unfinished(failures)) => {
            for failure in failures {
                match failure {
                    EndFailure::Process { pid: other, .. } if other != pid => {}
                    failure => panic!("{failure}"),
                }
            }
        }
        Err(error) => panic!("{error}"),
    }
}
