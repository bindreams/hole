use super::*;
use crate::unsafe_folders::{Cause, Purpose, UnsafeFolder};
use tracing::Level;

/// The status and the message `failure` is answered with, and the log at `level`.
fn told(level: Level, failure: UpdateFailure) -> (StatusCode, String, String) {
    let mut answer = None;
    let log = garter::tracing_test::captured_at(level, || answer = Some(UpdateApplyError::from(failure)));
    match answer.unwrap() {
        UpdateApplyError::Failed((status, Json(ErrorResponse { message }))) => (status, message, log),
        refused => panic!("{refused:?}"),
    }
}

fn unsafe_folder(purpose: Purpose, path: &str, causes: Vec<Cause>) -> UnsafeFolders {
    UnsafeFolders {
        purpose,
        folders: vec![UnsafeFolder {
            path: path.into(),
            causes,
        }],
    }
}

/// An error over the system's own, as a path-naming layer makes it.
#[derive(Debug, thiserror::Error)]
#[error("write {path}")]
struct AtPath {
    path: &'static str,
    source: io::Error,
}

#[skuld::test]
fn a_cause_that_can_hold_a_path_is_in_the_debug_log_alone() {
    type Failure = fn() -> UpdateFailure;
    let hidden = "/Users/someone/secret";
    let table: [(&str, Failure); 5] = [
        ("PayloadSource", || {
            UpdateFailure::PayloadSource(io::Error::other("/Users/someone/secret"))
        }),
        ("Extraction", || {
            UpdateFailure::Extraction(io::Error::other("read /Users/someone/secret"))
        }),
        ("NotTheService", || {
            UpdateFailure::StagingFolders(StagingFoldersError::NotTheService("/Users/someone/secret".into()))
        }),
        ("Unsafe", || {
            let folders = unsafe_folder(
                Purpose::UpdateFiles,
                "/Users/someone/secret",
                vec![Cause::Owner { uid: 501 }],
            );
            UpdateFailure::StagingFolders(StagingFoldersError::Unsafe(folders))
        }),
        ("unsafe helper folder", || {
            let folders = unsafe_folder(Purpose::Service, "/Users/someone/secret", vec![Cause::AccessList]);
            UpdateFailure::Extraction(io::Error::other(folders))
        }),
    ];
    for (what, failure) in table {
        let (_, _, log) = told(Level::INFO, failure());
        assert_eq!(log.lines().count(), 1, "{what}: {log}");
        assert!(log.contains("the update ended without a cutover"), "{what}: {log}");
        assert!(!log.contains(hidden), "{what}: {log}");

        let (_, _, log) = told(Level::DEBUG, failure());
        assert!(log.contains(hidden), "{what}: {log}");
    }
}

const DISK_FULL: i32 = if cfg!(windows) { 112 } else { 28 };

/// A full disk shows without the debug log.
#[skuld::test]
fn the_systems_error_under_a_failure_is_in_the_log() {
    const PATH: &str = "/Users/someone/secret";
    let system = || io::Error::from_raw_os_error(DISK_FULL);
    let folders = |cause| unsafe_folder(Purpose::UpdateFiles, PATH, vec![Cause::AccessList, cause]);
    let source = AtPath {
        path: PATH,
        source: system(),
    };
    for failure in [
        UpdateFailure::Extraction(io::Error::other(source)),
        UpdateFailure::Extraction(io::Error::other(folders(Cause::Unreadable(system().into())))),
        UpdateFailure::StagingFolders(StagingFoldersError::Unsafe(folders(Cause::NotMade(system().into())))),
    ] {
        let what = format!("{failure:?}");

        let (_, _, log) = told(Level::INFO, failure);

        assert!(log.contains(&system().to_string()), "{what}: {log}");
        assert!(!log.contains(PATH), "{what}: {log}");
    }
}

#[skuld::test]
fn the_cause_of_a_failure_with_no_path_in_it_is_in_the_log() {
    for failure in [
        UpdateFailure::Driver(io::Error::other("the cause")),
        UpdateFailure::Marker(StoreError::Io(io::Error::other("the cause"))),
        UpdateFailure::PayloadCopy(io::Error::other("the cause")),
        UpdateFailure::Launch(io::Error::other("the cause")),
    ] {
        let (status, message, log) = told(Level::INFO, failure);

        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(message.ends_with(": the cause"), "{message}");
        assert_eq!(log.lines().count(), 1, "{log}");
        assert!(log.contains("the cause"), "{log}");
    }
}

/// The app shows the message as it is.
#[skuld::test]
fn the_answer_to_a_failed_extraction_names_no_path() {
    let e = io::Error::other("read C:\\ProgramData\\hole\\state\\.update-staging\\hole.exe");

    let (status, message, _) = told(Level::INFO, UpdateFailure::Extraction(e));

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(message, "update extraction failed");
}

#[skuld::test]
fn an_extraction_refused_by_a_folder_answers_with_the_folder_and_its_fix() {
    let folders = unsafe_folder(
        Purpose::Service,
        "/Library/PrivilegedHelperTools",
        vec![Cause::Mode { mode: 0o777 }, Cause::AccessList],
    );

    let (status, message, _) = told(Level::INFO, UpdateFailure::Extraction(io::Error::other(folders)));

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    for part in [
        "/Library/PrivilegedHelperTools: its mode is 777, its access list lets others change it",
        "sudo chmod go-w '/Library/PrivilegedHelperTools'",
        "sudo chmod -N '/Library/PrivilegedHelperTools'",
    ] {
        assert!(message.contains(part), "{part}: {message}");
    }
}

#[skuld::test]
fn an_update_refused_by_the_services_folder_answers_with_the_folder_and_its_fix() {
    let folders = unsafe_folder(Purpose::UpdateFiles, "/var/db/hole", vec![Cause::Owner { uid: 501 }]);
    let failure = UpdateFailure::StagingFolders(StagingFoldersError::Unsafe(folders));

    let (status, message, log) = told(Level::DEBUG, failure);

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        message,
        "Hole does not prepare an update where someone other than root can change it, or in a folder it cannot check. \
         Fix these, then try again.\n\n/var/db/hole: it is owned by uid 501\n\n\
         Run this in Terminal:\n\nsudo chown root:wheel '/var/db/hole'"
    );
    assert!(log.contains("/var/db/hole (it is owned by uid 501)"), "{log}");
}

#[skuld::test]
fn an_update_through_a_bridge_started_by_hand_answers_without_its_folder() {
    let failure = UpdateFailure::StagingFolders(StagingFoldersError::NotTheService("/Users/someone/state".into()));

    let (status, message, _) = told(Level::INFO, failure);

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        message,
        "an update needs Hole's installed service, and this bridge was started by hand"
    );
}

/// What only `source()` carries.
#[skuld::test]
fn a_failed_extraction_logs_its_cause_chain() {
    let root = crate::test_support::MOCK_ROOT_CAUSE;

    let (_, _, log) = told(
        Level::DEBUG,
        UpdateFailure::Extraction(crate::test_support::io_error_hiding(root)),
    );

    assert!(log.contains(root), "{log}");
}
