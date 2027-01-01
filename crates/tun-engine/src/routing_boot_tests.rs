//! Which start of the computer a route record is from, and what that makes of it: a restart empties the route table, so a
//! route that an earlier start's record names is another program's.

use std::cell::RefCell;
use std::path::Path;
use std::sync::Arc;

use util::versioned_file::Loaded;

use super::routing_tests::{installed_guards, V4_LOW};
use super::routing_unreadable_tests::{
    leave_record, logs_of, persisted_with_no_routes, record_that_is_a_directory, recorded, unreadable_records,
    write_record,
};
use super::state::STATE_FILE_NAME;
use super::*;

const NAMED: [RouteId; 2] = [V4_LOW, RouteId::ServerBypass];

fn this_boot() -> BootId {
    BootId::new("this start")
}

fn earlier_boot() -> BootId {
    BootId::new("an earlier start")
}

fn leave_record_of(dir: &Path, boot: Option<BootId>) {
    let record = state::RouteState {
        boot,
        ..leave_record(dir, NAMED.to_vec())
    };
    state::write(&state::file(dir), &record, None).unwrap();
}

/// A start of the bridge in `boot`. Each delete is confirmed once `runs` has seen it.
fn recover_with(dir: &Path, boot: &ThisBoot, runs: impl Fn(&RouteCommand)) {
    recover_routes_with(
        dir,
        None,
        boot,
        |cmd, _| {
            runs(cmd);
            Ok(())
        },
        |_, _| {},
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Absent,
        |_lock, _| {},
    );
}

/// The routes whose delete a start of the bridge in `boot` issued.
fn deleted_in(dir: &Path, boot: &ThisBoot) -> Vec<RouteId> {
    let deleted = RefCell::new(Vec::new());
    recover_with(dir, boot, |cmd| deleted.borrow_mut().push(cmd.id));
    deleted.into_inner()
}

fn no_command_may_run(cmd: &RouteCommand) {
    panic!("a route command ran: {:?}", cmd.id);
}

/// The record and its backups.
fn files(dir: &Path) -> Vec<String> {
    let entries = std::fs::read_dir(dir).unwrap();
    entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with(STATE_FILE_NAME))
        .collect()
}

#[skuld::test]
fn a_record_of_an_earlier_start_of_the_computer_is_discarded_and_no_route_touched() {
    for first_recovery in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        leave_record_of(dir.path(), Some(earlier_boot()));
        let boot = ThisBoot {
            id: Some(this_boot()),
            first_recovery,
        };

        recover_with(dir.path(), &boot, no_command_may_run);

        assert_eq!(files(dir.path()), [""; 0], "first: {first_recovery}");
    }
}

/// After a crash and a restart of the service, or a power-on that kept the kernel.
#[skuld::test]
fn a_record_of_this_start_of_the_computer_is_cleaned_up() {
    for first_recovery in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        leave_record_of(dir.path(), Some(this_boot()));
        let boot = ThisBoot {
            id: Some(this_boot()),
            first_recovery,
        };

        assert_eq!(deleted_in(dir.path(), &boot), NAMED, "first: {first_recovery}");

        assert_eq!(recorded(dir.path()), None);
    }
}

/// An older release's record, or one of a start that the system did not name, then or now.
#[skuld::test]
fn a_record_whose_start_of_the_computer_is_not_known_is_cleaned_up() {
    for (then, now) in [(None, Some(this_boot())), (Some(earlier_boot()), None), (None, None)] {
        for first_recovery in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            leave_record_of(dir.path(), then.clone());
            let boot = ThisBoot {
                id: now.clone(),
                first_recovery,
            };

            assert_eq!(deleted_in(dir.path(), &boot), NAMED, "{then:?}, {boot:?}");

            assert_eq!(recorded(dir.path()), None);
        }
    }
}

/// Nothing it could name is in the table: the restart emptied that, and no bridge has added a route since.
#[skuld::test]
fn an_unreadable_record_is_discarded_once_the_computer_restarted() {
    let first = ThisBoot {
        id: Some(this_boot()),
        first_recovery: true,
    };
    for (what, bytes) in unreadable_records() {
        let dir = tempfile::tempdir().unwrap();
        write_record(dir.path(), bytes);

        let logs = logs_of(|| recover_with(dir.path(), &first, no_command_may_run));

        assert!(matches!(state::load(dir.path()), Loaded::Absent), "{what}");
        assert_eq!(state::blocking(dir.path()), None, "{what}");
        assert!(logs.contains(STATE_FILE_NAME), "{what}: {logs}");
        assert!(!logs.contains("203.0.113.42"), "{what}: {logs}");
    }

    let dir = tempfile::tempdir().unwrap();
    record_that_is_a_directory(dir.path());
    recover_with(dir.path(), &first, no_command_may_run);
    assert_eq!(state::blocking(dir.path()), None, "a directory");
}

/// A bridge of this start may have added the routes that it names.
#[skuld::test]
fn an_unreadable_record_is_kept_at_a_later_recovery() {
    let later = ThisBoot {
        id: Some(this_boot()),
        first_recovery: false,
    };
    for (what, bytes) in unreadable_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_record(dir.path(), bytes);

        recover_with(dir.path(), &later, no_command_may_run);

        assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes, "{what}");
        assert_eq!(state::blocking(dir.path()), Some(path), "{what}");
    }
}

/// The recovery could not discard it, and the next start of a tunnel meets it.
#[skuld::test]
fn a_sweep_discards_a_record_of_an_earlier_start_of_the_computer() {
    let dir = tempfile::tempdir().unwrap();
    leave_record_of(dir.path(), Some(earlier_boot()));
    let runner = |cmd: &RouteCommand, _: BestEffortPhase| -> Result<(), CommandFailure> {
        no_command_may_run(cmd);
        Ok(())
    };

    sweep_record(&state::file(dir.path()), None, Some(&this_boot()), &runner).unwrap();

    assert_eq!(files(dir.path()), [""; 0]);
}

#[skuld::test]
fn an_install_records_the_start_of_the_computer() {
    for boot in [Some(this_boot()), None] {
        let dir = tempfile::tempdir().unwrap();
        let routing = SystemRouting::new(dir.path().to_path_buf(), None, boot.clone());

        let _routes = installed_guards(&routing);

        let record = state::load(dir.path()).into_actionable().unwrap().expect("a record");
        assert_eq!(record.boot, boot);
    }
}

/// The name cannot be taken away from the file.
struct RefusedRename;

impl util::versioned_file::Fs for RefusedRename {
    fn rename_noreplace(
        &self,
        _dir: &util::dir::Dir,
        _from: &std::ffi::OsStr,
        _to: &std::ffi::OsStr,
    ) -> std::io::Result<()> {
        Err(std::io::ErrorKind::PermissionDenied.into())
    }
}

#[skuld::test]
fn an_unreadable_record_that_cannot_be_discarded_stays() {
    for (what, bytes) in unreadable_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_record(dir.path(), bytes);
        let file = state::RouteFile::with_fs(dir.path(), Arc::new(RefusedRename));

        assert!(state::discard_unreadable(&file).is_err(), "{what}");

        assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes, "{what}");
    }
}

#[skuld::test]
fn only_an_unreadable_record_is_discarded_unread() {
    let dir = tempfile::tempdir().unwrap();
    let file = state::file(dir.path());
    assert!(!state::discard_unreadable(&file).unwrap(), "there is none");

    let record = persisted_with_no_routes();
    state::write(&file, &record, None).unwrap();
    assert!(!state::discard_unreadable(&file).unwrap(), "it can be read");
    assert_eq!(state::load(dir.path()).into_actionable().unwrap(), Some(record));
}
