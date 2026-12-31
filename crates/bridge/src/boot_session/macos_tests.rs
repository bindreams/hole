use super::*;
use crate::own_folders::service::service_tests::Service;

/// The kernel names the boot, and the same one each time.
#[skuld::test]
fn the_kernel_names_the_boot() {
    let boot = current_boot().unwrap();
    assert_eq!(boot.as_str().len(), 36, "{boot:?}");
    assert_eq!(current_boot().unwrap(), boot);
}

#[skuld::test]
fn a_start_after_a_record_is_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut session = ServiceBootSession::in_folder(dir.path());
    assert_eq!(session.read(), ThisBoot::FirstStart);

    for _again in 0..2 {
        session.record().unwrap();
        assert_eq!(session.read(), ThisBoot::Restart);
    }
}

#[skuld::test]
fn a_record_of_another_boot_is_from_before_this_one() {
    let dir = tempfile::tempdir().unwrap();
    let another = BootId("00000000-0000-0000-0000-000000000000".to_owned());
    write(dir.path(), &crate::test_support::OWN, &another).unwrap();
    let mut session = ServiceBootSession::in_folder(dir.path());
    assert_eq!(session.read(), ThisBoot::FirstStart);

    session.record().unwrap();
    assert_eq!(session.read(), ThisBoot::Restart);
}

/// The boot is unknown to one start only.
#[skuld::test]
fn a_record_that_cannot_be_read_is_replaced() {
    for unreadable in ["not json", r#"{"version":1}"#, r#"{"version":99,"boot":"x"}"#] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(STATE_FILE_NAME), unreadable).unwrap();
        let mut session = ServiceBootSession::in_folder(dir.path());
        assert_eq!(session.read(), ThisBoot::Unknown, "{unreadable}");

        session.record().unwrap();
        assert_eq!(session.read(), ThisBoot::Restart, "{unreadable}");
    }
}

/// The install comes before the service made its folders, or over those an earlier one left.
#[skuld::test]
fn an_install_records_the_boot_where_the_service_reads_it() {
    for service in [Service::new(), Service::installed()] {
        record_for_the_service(&service.own).unwrap();

        assert_eq!(
            ServiceBootSession::in_folder(&service.own.state).read(),
            ThisBoot::Restart
        );
    }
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
