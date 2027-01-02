use util::dir::Dir;

use super::*;
use crate::liveness::BridgeLiveness;
use crate::own_folders::service::service_tests::Service;
use crate::test_support::stated_boot::settle;

/// The kernel names the boot, and the same one each time.
#[skuld::test]
fn the_kernel_names_the_boot() {
    let boot = current_boot().unwrap();
    assert_eq!(boot.as_str().len(), 36, "{boot:?}");
    assert_eq!(current_boot().unwrap(), boot);
}

#[skuld::test]
fn the_choice_is_applied_once_in_a_boot() {
    let dir = tempfile::tempdir().unwrap();
    let session = ServiceBootSession::in_folder(dir.path());
    assert_eq!(settle(&session, false), StartupChoice::Due);
    assert_eq!(settle(&session, true), StartupChoice::Due, "it was not applied");

    for _start in 0..2 {
        assert_eq!(settle(&session, true), StartupChoice::NotDue);
    }
}

#[skuld::test]
fn a_record_of_another_boot_is_from_before_this_one() {
    let dir = tempfile::tempdir().unwrap();
    let another = BootId::new("00000000-0000-0000-0000-000000000000").unwrap();
    write(dir.path(), &crate::test_support::OWN, &another).unwrap();
    let session = ServiceBootSession::in_folder(dir.path());

    assert_eq!(settle(&session, true), StartupChoice::Due);
    assert_eq!(settle(&session, true), StartupChoice::NotDue);
}

/// In the next process too, which knows nothing of it.
#[skuld::test]
fn a_command_stands_over_the_choice() {
    let dir = tempfile::tempdir().unwrap();
    let session = ServiceBootSession::in_folder(dir.path());

    session.note_command();
    session.record_command().unwrap();

    assert_eq!(settle(&session, false), StartupChoice::Commanded);
    let next = ServiceBootSession::in_folder(dir.path());
    assert_eq!(settle(&next, false), StartupChoice::NotDue);
}

/// The record is made good once it can be.
#[skuld::test]
fn a_command_whose_record_failed_stands() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::write(&state, "no folder").unwrap();
    let session = ServiceBootSession::in_folder(&state);
    session.note_command();
    session.record_command().unwrap_err();
    std::fs::remove_file(&state).unwrap();
    std::fs::create_dir(&state).unwrap();

    assert_eq!(settle(&session, false), StartupChoice::Commanded);

    let next = ServiceBootSession::in_folder(&state);
    assert_eq!(settle(&next, false), StartupChoice::NotDue);
}

/// The boot is unknown to one start only.
#[skuld::test]
fn a_record_that_cannot_be_read_is_replaced() {
    for unreadable in ["not json", r#"{"version":1}"#, r#"{"version":99,"boot":"x"}"#] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(STATE_FILE_NAME), unreadable).unwrap();
        let session = ServiceBootSession::in_folder(dir.path());

        assert_eq!(settle(&session, true), StartupChoice::Unknown, "{unreadable}");
        assert_eq!(settle(&session, true), StartupChoice::NotDue, "{unreadable}");
    }
}

/// Another bridge still runs, a foreground one, or an `unlock`. The folder of the second is not as the service makes it.
#[skuld::test]
fn an_install_beside_another_bridge_is_refused_and_records_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    for mode in [0o700, 0o777] {
        let service = Service::installed();
        let folder = Dir::open_to_take(&service.own.state).unwrap();
        let running = BridgeLiveness::try_acquire_in(&folder).unwrap().unwrap();
        std::fs::set_permissions(&service.own.state, std::fs::Permissions::from_mode(mode)).unwrap();

        let refused = record_for_the_service(&service.own).unwrap_err();

        assert_eq!(
            refused.to_string(),
            format!(
                "Hole was not installed: another Hole bridge, or `hole bridge unlock`, is using {}. End it, then install \
                 again.",
                service.own.state.display()
            )
        );
        let found = std::fs::metadata(&service.own.state).unwrap().permissions().mode();
        assert_eq!(found & 0o777, mode, "the folder was changed");
        assert!(!service.own.state.join(STATE_FILE_NAME).exists(), "{mode:o}: recorded");

        // As the text says.
        drop(running);
        record_for_the_service(&service.own).unwrap();
        let session = ServiceBootSession::in_folder(&service.own.state);
        assert_eq!(settle(&session, false), StartupChoice::NotDue);
    }
}

/// The install comes before the service made its folders, or over those an earlier one left.
#[skuld::test]
fn an_install_records_the_boot_where_the_service_reads_it() {
    for service in [Service::new(), Service::installed()] {
        record_for_the_service(&service.own).unwrap();

        assert_eq!(
            settle(&ServiceBootSession::in_folder(&service.own.state), false),
            StartupChoice::NotDue
        );
    }
}

/// The install ends with this failure, before it replaces a file of the service.
#[skuld::test]
fn an_install_that_cannot_record_the_boot_says_so() {
    let service = Service::installed();
    std::fs::remove_dir_all(&service.own.state).unwrap();
    std::fs::write(&service.own.state, "no folder").unwrap();

    record_for_the_service(&service.own).unwrap_err();
}

/// The start that follows would repair them. An install that refused them would leave no service to do it.
#[skuld::test]
fn an_install_repairs_the_state_folder() {
    use std::os::unix::fs::PermissionsExt;
    let service = Service::installed();
    std::fs::set_permissions(&service.own.state, std::fs::Permissions::from_mode(0o777)).unwrap();

    record_for_the_service(&service.own).unwrap();

    let mode = std::fs::metadata(&service.own.state).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
}
