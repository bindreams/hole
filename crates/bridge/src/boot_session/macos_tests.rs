use std::cell::RefCell;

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
    write(dir.path(), &crate::test_support::OWN, &another_boot()).unwrap();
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

fn another_boot() -> BootId {
    BootId::new("00000000-0000-0000-0000-000000000000")
}

#[skuld::test]
fn a_recovery_is_the_first_of_a_boot_until_one_is_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let session = || ServiceBootSession::in_folder(dir.path());
    assert!(session().is_first_recovery());
    assert!(session().is_first_recovery(), "the first was cut short");

    session().record_recovery().unwrap();

    assert!(!session().is_first_recovery());
}

#[skuld::test]
fn a_recovery_after_one_of_another_boot_is_the_first() {
    for record in [
        format!(r#"{{"version":1,"boot":"{}"}}"#, another_boot().as_str()),
        format!(
            r#"{{"version":1,"boot":"{0}","recovered":"{0}"}}"#,
            another_boot().as_str()
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(STATE_FILE_NAME), &record).unwrap();

        let session = ServiceBootSession::in_folder(dir.path());

        assert!(session.is_first_recovery(), "{record}");
        session.record_recovery().unwrap();
        assert!(!session.is_first_recovery(), "{record}");
    }
}

/// An install handles the boot. Before it, a bridge of an earlier release may have run.
#[skuld::test]
fn a_recovery_after_an_install_or_a_handled_startup_is_not_the_first() {
    let service = Service::installed();
    record_for_the_service(&service.own, &nothing_to_wait_for).unwrap();
    assert!(!ServiceBootSession::in_folder(&service.own.state).is_first_recovery());

    let dir = tempfile::tempdir().unwrap();
    let session = ServiceBootSession::in_folder(dir.path());
    settle(&session, true);
    assert!(!session.is_first_recovery());
}

/// Each is kept when the other is written.
#[skuld::test]
fn a_recorded_recovery_leaves_the_startup_choice_due() {
    let dir = tempfile::tempdir().unwrap();
    let session = || ServiceBootSession::in_folder(dir.path());
    session().record_recovery().unwrap();

    assert_eq!(settle(&session(), true), StartupChoice::Due);
    assert_eq!(settle(&session(), true), StartupChoice::NotDue);
    let record = VersionedFile::<BootRecord>::new(dir.path()).observe().loaded;
    let record = record.into_actionable().unwrap().unwrap();
    assert_eq!(record.recovered, Some(current_boot().unwrap()));

    session().record_recovery().unwrap();
    assert_eq!(settle(&session(), true), StartupChoice::NotDue);
}

/// Such a file makes the startup choice unknown, which a recovery does not change.
#[skuld::test]
fn a_record_that_cannot_be_read_tells_of_no_first_recovery_and_stays() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(STATE_FILE_NAME);
    std::fs::write(&path, "not json").unwrap();
    let session = ServiceBootSession::in_folder(dir.path());

    assert!(!session.is_first_recovery());
    session.record_recovery().unwrap();

    assert_eq!(std::fs::read_to_string(&path).unwrap(), "not json");
    assert_eq!(settle(&session, false), StartupChoice::Unknown);
}

fn nothing_to_wait_for() {
    panic!("no bridge runs in the folder");
}

/// The bridge that the reinstall stopped has not ended yet.
#[skuld::test]
fn an_install_waits_for_the_bridge_that_still_runs() {
    let service = Service::installed();
    let folder = Dir::open_to_take(&service.own.state).unwrap();
    let running = RefCell::new(Some(BridgeLiveness::try_acquire_in(&folder).unwrap().unwrap()));
    let end_it = || {
        drop(
            running
                .borrow_mut()
                .take()
                .expect("it waits after the bridge has ended"),
        )
    };

    record_for_the_service(&service.own, &end_it).unwrap();

    assert!(running.borrow().is_none(), "the install did not wait");
    let session = ServiceBootSession::in_folder(&service.own.state);
    assert_eq!(settle(&session, false), StartupChoice::NotDue);
}

/// The install comes before the service made its folders, or over those an earlier one left.
#[skuld::test]
fn an_install_records_the_boot_where_the_service_reads_it() {
    for service in [Service::new(), Service::installed()] {
        record_for_the_service(&service.own, &nothing_to_wait_for).unwrap();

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

    record_for_the_service(&service.own, &nothing_to_wait_for).unwrap_err();
}

/// The start that follows would repair them. An install that refused them would leave no service to do it.
#[skuld::test]
fn an_install_repairs_the_state_folder() {
    use std::os::unix::fs::PermissionsExt;
    let service = Service::installed();
    std::fs::set_permissions(&service.own.state, std::fs::Permissions::from_mode(0o777)).unwrap();

    record_for_the_service(&service.own, &nothing_to_wait_for).unwrap();

    let mode = std::fs::metadata(&service.own.state).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
}
