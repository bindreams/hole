//! The uninstall's pass over an image's processes (`platform::os::end_processes_running`), against a real service and
//! the real Restart Manager.
//!
//! The service runs a copy of the helper, so the pass meets no process of another test.

use std::path::{Path, PathBuf};

use hole_bridge::cutover::os::windows::WindowsCutoverOs;
use hole_bridge::cutover::os::CutoverOs;
use hole_bridge::platform::os::{end_processes_running, EndReport};

use super::sid_probes::run_helper_as_system;
use super::{install_a_service_with_an_orphan, left_behind, scm_probe, ProvisionedService, GLOBAL_NET_STATE, TUN};

/// A copy of the helper in `dir`.
fn helper_copy(dir: &Path) -> PathBuf {
    let copy = dir.join("test_service.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_test_service"), &copy).expect("copy the helper");
    copy
}

/// The Restart Manager names a service by its service name, so the pass leaves it running and reports its process id.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn cutover_global_net_state_end_processes_leaves_a_running_service_and_reports_its_process() {
    let dir = tempfile::tempdir().unwrap();
    let image = helper_copy(dir.path());
    let pid_log = dir.path().join("pids.log");
    let _service = ProvisionedService::install_with_args(&image, super::pid_log_args(&pid_log));
    let mut os = WindowsCutoverOs {
        images: vec![],
        target_version: "test".into(),
    };
    CutoverOs::start_service_wait_running(&mut os).expect("bring the service up");
    let pid = scm_probe::service_process_id();

    let report = end_processes_running(&image).expect("the pass");

    assert_eq!(left_behind::still_running(&pid_log), [pid], "the service was ended");
    assert_eq!(
        report,
        EndReport {
            exited: 0,
            services_left: vec![pid],
        }
    );
}

/// A process the service started, as it starts the update's cutover child, has the service's token and an access list
/// of its own. The MSI's LocalSystem, which has no debug privilege, can still open and end it. The service is left
/// running.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn cutover_global_net_state_end_processes_as_system_ends_a_child_of_the_service_without_the_debug_privilege() {
    let dir = tempfile::tempdir().unwrap();
    let image = helper_copy(dir.path());
    let pid_log = dir.path().join("pids.log");
    let (_service, logged) = install_a_service_with_an_orphan(&image, &pid_log);
    let service = scm_probe::service_process_id();
    assert!(logged.contains(&service), "{service} is not among {logged:?}");
    let out = dir.path().join("out.txt");

    run_helper_as_system(
        "--end-processes",
        image.to_str().expect("the path is UTF-8"),
        &out,
        "End",
    );

    let report = std::fs::read_to_string(&out).expect("the pass wrote its report");
    assert_eq!(
        left_behind::still_running(&pid_log),
        [service],
        "only the service is left running: {report}"
    );
    let outcome: Result<EndReport, ()> = Ok(EndReport {
        exited: 1,
        services_left: vec![service],
    });
    assert_eq!(report, format!("caller: S-1-5-18\noutcome: {outcome:?}\n"));
}
