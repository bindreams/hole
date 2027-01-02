//! Proofs, against a real service and the real `hole` group, of who may start the service
//! (`hole_bridge::platform::os::let_the_group_start_the_service`).
//!
//! The member is this test's own account with Administrators taken out of its token. It joins the group after it signed in,
//! so its token does not carry the group, as that of a person who has just installed Hole.

use std::path::Path;
use std::process::Command;

use hole_bridge::cutover::os::CutoverOs;
use hole_bridge::platform::os::{let_the_group_start_the_service, SERVICE_NAME};
use hole_bridge::service_scm::{run_via_notify, OnStopped, SystemScmActor};
use windows::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows::Win32::Security::RevertToSelf;
use windows_service::service::{ServiceAccess, ServiceStartType, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use super::start_type_lock_proofs::as_a_standard_user;
use super::{ProvisionedService, WindowsCutoverOs, GLOBAL_NET_STATE, TUN};

fn helper() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_test_service"))
}

/// A `hole` group of the test's own, deleted on drop.
struct HoleGroup;

impl HoleGroup {
    fn create() -> Self {
        let found = net(&["localgroup", "hole"]);
        assert!(
            !found,
            "this computer has a `hole` group, whose members this test would change; uninstall Hole and delete the group"
        );
        hole_bridge::group::create_group().expect("create the hole group");
        HoleGroup
    }

    fn add_this_account(&self) {
        hole_bridge::group::add_user_to_group(&this_account()).expect("join the hole group");
    }

    fn remove_this_account(&self) {
        assert!(
            net(&["localgroup", "hole", &this_account(), "/delete"]),
            "leave the group"
        );
    }
}

impl Drop for HoleGroup {
    fn drop(&mut self) {
        if let Err(e) = hole_bridge::group::delete_group() {
            eprintln!("teardown: the hole group was not deleted: {e}");
        }
    }
}

fn this_account() -> String {
    std::env::var("USERNAME").expect("the name of this account")
}

/// Whether `net.exe` did it.
fn net(args: &[&str]) -> bool {
    Command::new("net.exe")
        .args(args)
        .output()
        .expect("run net.exe")
        .status
        .success()
}

/// Opens the service for `access` as the member. `Err` holds the Win32 code.
fn open_as_the_member(access: ServiceAccess) -> Result<(), i32> {
    as_a_standard_user(|| {
        let manager =
            ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).expect("open the SCM");
        match manager.open_service(SERVICE_NAME, access) {
            Ok(_) => Ok(()),
            Err(windows_service::Error::Winapi(e)) => Err(e.raw_os_error().expect("a Win32 error")),
            Err(e) => panic!("opening the service: {e}"),
        }
    })
}

const REFUSED: Result<(), i32> = Err(ERROR_ACCESS_DENIED.0 as i32);

fn service() -> windows_service::service::Service {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .expect("open the SCM")
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG)
        .expect("open the service")
}

/// Red under: a list that is not written.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn cutover_global_net_state_an_admitted_member_may_start_the_service_and_not_stop_it() {
    let group = HoleGroup::create();
    let _service = ProvisionedService::install(helper());
    assert_eq!(open_as_the_member(ServiceAccess::START), REFUSED, "before it joins");

    group.add_this_account();
    let_the_group_start_the_service().expect("let the group start the service");

    as_a_standard_user(|| {
        let mut scm = SystemScmActor::open(SERVICE_NAME)?;
        // What the handles may do is decided by now. Windows grants the wait to a process that has the member's token, and
        // refuses it to a thread that impersonates that token in an elevated process.
        // SAFETY: plain FFI on this thread.
        unsafe { RevertToSelf() }.expect("end the impersonation");
        run_via_notify(&mut scm, OnStopped::Start)
    })
    .expect("the member starts the service");
    assert_eq!(
        service().query_status().expect("query the service").current_state,
        ServiceState::Running
    );
    assert_eq!(open_as_the_member(ServiceAccess::STOP), REFUSED);

    group.remove_this_account();
    let_the_group_start_the_service().expect("take the start from a former member");

    assert_eq!(open_as_the_member(ServiceAccess::START), REFUSED, "after it has left");
}

/// A service that an earlier release registered, and that a person has set to Manual.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn cutover_global_net_state_an_old_service_is_brought_up_to_date_at_a_start() {
    let group = HoleGroup::create();
    group.add_this_account();
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("sid-repair.log");
    // The flag runs the repairs of a start of the bridge.
    let _service = ProvisionedService::install_without_sid_with_args(
        helper(),
        vec!["--sid-repair-log".into(), log.into_os_string()],
    );
    assert_eq!(
        open_as_the_member(ServiceAccess::START),
        REFUSED,
        "as it was registered"
    );

    let mut os = WindowsCutoverOs {
        images: vec![],
        target_version: semver::Version::new(9, 9, 9),
    };
    os.start_service_wait_running().expect("start the service");

    assert_eq!(open_as_the_member(ServiceAccess::START), Ok(()));
    assert_eq!(
        service().query_config().expect("query the service").start_type,
        ServiceStartType::OnDemand
    );
}
