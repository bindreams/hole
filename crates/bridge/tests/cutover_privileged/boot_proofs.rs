//! The record of the power-on under a service's key in HKLM, against this computer's event log.

use hole_bridge::boot_session::windows::ServiceBootSession;
use hole_bridge::boot_session::{BootSession, StartupChoice};
use hole_bridge::platform::os::{self, SERVICE_NAME};
use windows_registry::LOCAL_MACHINE;

use super::{scm_deletion, ProvisionedService, GLOBAL_NET_STATE, TUN};

/// A key among the services' that is no service's, removed when dropped.
struct ScratchServiceKey(String);

impl ScratchServiceKey {
    fn create() -> Self {
        let path = format!(
            r"SYSTEM\CurrentControlSet\Services\HoleBootSessionTest-{}",
            std::process::id()
        );
        LOCAL_MACHINE.create(&path).expect("create the scratch service key");
        Self(path)
    }
}

impl Drop for ScratchServiceKey {
    fn drop(&mut self) {
        let _ = LOCAL_MACHINE.remove_tree(&self.0);
    }
}

/// What a start of the service whose record `session` reads decides, once the log has answered. `applied`: whether it
/// then applies the choice.
fn start(session: ServiceBootSession, applied: bool) -> StartupChoice {
    let (startups, _startups) = tokio::sync::mpsc::unbounded_channel();
    let (ready_tx, ready) = tokio::sync::oneshot::channel();
    session.watch(startups, ready_tx);
    ready.blocking_recv().expect("the log is watched");
    let decision = session.decide();
    let choice = decision.choice();
    decision.carried_out(applied);
    choice
}

#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn cutover_global_net_state_the_boot_key_reads_this_boot_after_a_record() {
    let key = ScratchServiceKey::create();
    let session = || ServiceBootSession::of_service_key(&key.0);
    assert_eq!(start(session(), true), StartupChoice::Due);
    assert_eq!(start(session(), true), StartupChoice::NotDue);

    // A volatile key takes no key that is not.
    let service = LOCAL_MACHINE.create(&key.0).unwrap();
    service.create("stable").expect("the service's key is not volatile");
}

/// `install` starts nothing, so what the record says when it returns is what the first start reads.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn cutover_global_net_state_an_install_records_the_boot_before_the_bridge_can_start() {
    let helper = std::path::Path::new(env!("CARGO_BIN_EXE_test_service"));
    ProvisionedService::require_no_leftover();
    // Deleted on drop, whatever `install` got done before it failed.
    let _service = ProvisionedService;
    for install in ["the first install", "a reinstall"] {
        assert_eq!(
            start(ServiceBootSession::installed(), false),
            StartupChoice::Due,
            "{install}"
        );

        os::install(helper).expect("install the service");

        assert_eq!(
            start(ServiceBootSession::installed(), false),
            StartupChoice::NotDue,
            "{install}"
        );
        // A bridge that the install replaced may have added routes since the computer started.
        assert!(!ServiceBootSession::installed().is_first_recovery(), "{install}");
        os::uninstall().expect("uninstall the service");
        scm_deletion::wait_until_deleted(SERVICE_NAME).expect("the service is deleted, and its key with it");
    }
}
