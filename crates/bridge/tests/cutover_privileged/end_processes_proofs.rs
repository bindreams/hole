//! The uninstall's pass over an image's processes (`platform::os::end_processes_running`), against a real service.

use std::time::Duration;

use hole_bridge::cutover::os::windows::WindowsCutoverOs;
use hole_bridge::cutover::os::CutoverOs;
use hole_bridge::platform::os::{end_processes_running, EndReport};

use super::{scm_probe, ProvisionedService, GLOBAL_NET_STATE, TUN};

/// A process of the service that runs the image is left running, and the report names it.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn cutover_global_net_state_end_processes_leaves_the_service_running_and_names_its_process() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("hole.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_test_service"), &image).expect("copy the helper");
    let _service = ProvisionedService::install(&image);
    let mut os = WindowsCutoverOs {
        images: vec![],
        target_version: "test".into(),
    };
    CutoverOs::start_service_wait_running(&mut os).expect("bring the service up");
    let pid = scm_probe::service_process_id();

    // The pass ends and waits for nothing here, so the limit does not matter.
    let report = end_processes_running(&image, Duration::ZERO).expect("the pass");

    assert_eq!(
        report,
        EndReport {
            exited: 0,
            services_left: vec![pid],
        }
    );
    assert_eq!(scm_probe::service_process_id(), pid, "the service was ended");
}
