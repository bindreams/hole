//! Which start of the computer a route record is from, by its name, and what that makes of it: a restart empties the
//! route table, so a route that an earlier start's record names is another program's.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use super::routing_tests::{installed_guards, V4_LOW};
use super::routing_unreadable_tests::{leave_record, logs_of, server, unreadable_records};
use super::state::STATE_FILE_NAME;
use super::*;

const NAMED: [RouteId; 2] = [V4_LOW, RouteId::ServerBypass];
const OF_THIS_START: &str = "bridge-routes.134122-this.json";
const OF_ANOTHER: &str = "bridge-routes.133998-another.json";

fn this_boot() -> BootId {
    BootId::new("134122-this").unwrap()
}

/// A readable record with the name `name`.
fn leave_record_named(dir: &Path, name: &str) {
    leave_record(dir, NAMED.to_vec());
    std::fs::rename(dir.join(STATE_FILE_NAME), dir.join(name)).unwrap();
}

/// A start of the bridge. Each delete is confirmed.
fn deleted_by_a_recovery(dir: &Path, boot: Option<&BootId>) -> Vec<RouteId> {
    let deleted = RefCell::new(Vec::new());
    recover_routes_with(
        dir,
        None,
        boot,
        |cmd, _| {
            deleted.borrow_mut().push(cmd.id);
            Ok(())
        },
        |_, _| {},
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Absent,
        |_lock, _| {},
    );
    deleted.into_inner()
}

/// What a start of a tunnel meets: the sweep before it. No delete may run.
fn sweep_before_a_start(dir: &Path, boot: Option<&BootId>) -> Result<(), RoutingError> {
    sweep_records(dir, None, boot, &|cmd: &RouteCommand, _: BestEffortPhase| {
        panic!("a route command ran: {:?}", cmd.id)
    })
}

fn refused_over(answer: Result<(), RoutingError>) -> PathBuf {
    match answer {
        Err(RoutingError::StateUnreadable { path }) => path,
        other => panic!("not refused over an unreadable record: {other:?}"),
    }
}

/// The names of the records in `dir`, and of whatever was made of one.
fn files(dir: &Path) -> Vec<String> {
    let entries = std::fs::read_dir(dir).unwrap();
    let mut names: Vec<String> = entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.contains("bridge-routes"))
        .collect();
    names.sort();
    names
}

#[skuld::test]
fn a_record_of_another_start_is_removed_and_no_route_touched() {
    let dir = tempfile::tempdir().unwrap();
    leave_record_named(dir.path(), OF_ANOTHER);
    for (n, (_, bytes)) in unreadable_records().into_iter().enumerate() {
        std::fs::write(dir.path().join(format!("bridge-routes.{n}.json")), bytes).unwrap();
    }

    assert_eq!(deleted_by_a_recovery(dir.path(), Some(&this_boot())), []);

    assert_eq!(files(dir.path()), [""; 0]);
    sweep_before_a_start(dir.path(), Some(&this_boot())).unwrap();
}

/// A name that cannot be unlinked as a file is: one a person made a folder of.
#[skuld::test]
fn a_record_of_another_start_that_cannot_be_removed_stays_and_refuses_nothing() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(OF_ANOTHER)).unwrap();
    std::fs::write(dir.path().join(OF_ANOTHER).join("in it"), "").unwrap();
    leave_record_named(dir.path(), "bridge-routes.0.json");

    let mut deleted = Vec::new();
    let logs = logs_of(|| deleted = deleted_by_a_recovery(dir.path(), Some(&this_boot())));

    assert_eq!(deleted, []);
    assert_eq!(files(dir.path()), [OF_ANOTHER], "the other one went");
    assert!(logs.contains(OF_ANOTHER), "{logs}");
    sweep_before_a_start(dir.path(), Some(&this_boot())).unwrap();
}

/// After a crash and a restart of the service, or a power-on that kept the kernel. A record without a start is of an
/// older release, or from a time when the system did not tell.
#[skuld::test]
fn a_record_of_this_start_or_of_none_is_cleaned_up() {
    for name in [OF_THIS_START, STATE_FILE_NAME] {
        let dir = tempfile::tempdir().unwrap();
        leave_record_named(dir.path(), name);

        assert_eq!(deleted_by_a_recovery(dir.path(), Some(&this_boot())), NAMED, "{name}");

        assert_eq!(files(dir.path()), [""; 0], "{name}");
    }
}

#[skuld::test]
fn an_unreadable_record_of_this_start_refuses_a_tunnel_until_a_restart() {
    for (what, bytes) in unreadable_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(OF_THIS_START);
        std::fs::write(&path, bytes).unwrap();

        assert_eq!(deleted_by_a_recovery(dir.path(), Some(&this_boot())), [], "{what}");

        assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes, "{what}");
        let refusal = refused_over(sweep_before_a_start(dir.path(), Some(&this_boot())));
        assert_eq!(refusal, path, "{what}");

        let restarted = BootId::new("134122-next").unwrap();
        assert_eq!(deleted_by_a_recovery(dir.path(), Some(&restarted)), [], "{what}");
        sweep_before_a_start(dir.path(), Some(&restarted)).unwrap();
        assert_eq!(files(dir.path()), [""; 0], "{what}");
    }
}

#[skuld::test]
fn an_unreadable_record_of_no_start_becomes_one_of_this_start() {
    for (what, bytes) in unreadable_records() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(STATE_FILE_NAME), bytes).unwrap();

        assert_eq!(deleted_by_a_recovery(dir.path(), Some(&this_boot())), [], "{what}");

        assert_eq!(files(dir.path()), [OF_THIS_START], "{what}");
        let path = dir.path().join(OF_THIS_START);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes, "{what}");
        assert_eq!(
            refused_over(sweep_before_a_start(dir.path(), Some(&this_boot()))),
            path,
            "{what}"
        );
    }
}

/// The system told the start to one bridge and not to the next. Two restarts would be needed if either stayed.
#[skuld::test]
fn an_unreadable_record_of_no_start_replaces_an_unreadable_one_of_this_start() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(OF_THIS_START), "{").unwrap();
    std::fs::write(dir.path().join(STATE_FILE_NAME), "{").unwrap();

    refused_over(sweep_before_a_start(dir.path(), Some(&this_boot())));

    assert_eq!(files(dir.path()), [OF_THIS_START]);
}

/// The renaming fails: a folder that is not empty has the name.
#[skuld::test]
fn an_unreadable_record_of_no_start_that_cannot_be_renamed_stays_and_refuses() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(STATE_FILE_NAME), "{").unwrap();
    std::fs::create_dir(dir.path().join(OF_THIS_START)).unwrap();
    std::fs::write(dir.path().join(OF_THIS_START).join("in it"), "").unwrap();

    let logs = logs_of(|| assert_eq!(deleted_by_a_recovery(dir.path(), Some(&this_boot())), []));

    assert_eq!(files(dir.path()), [OF_THIS_START, STATE_FILE_NAME]);
    assert!(logs.contains("could not be named for this start"), "{logs}");
    refused_over(sweep_before_a_start(dir.path(), Some(&this_boot())));
}

/// Whether the routes in a record that names a start are still Hole's cannot be told then.
#[skuld::test]
fn with_this_start_unknown_only_a_record_of_no_start_counts() {
    let dir = tempfile::tempdir().unwrap();
    leave_record_named(dir.path(), OF_ANOTHER);
    std::fs::write(dir.path().join(OF_THIS_START), "{").unwrap();

    assert_eq!(deleted_by_a_recovery(dir.path(), None), []);
    sweep_before_a_start(dir.path(), None).unwrap();
    assert_eq!(files(dir.path()), [OF_ANOTHER, OF_THIS_START]);

    leave_record_named(dir.path(), STATE_FILE_NAME);
    assert_eq!(deleted_by_a_recovery(dir.path(), None), NAMED);
    assert_eq!(files(dir.path()), [OF_ANOTHER, OF_THIS_START]);

    let path = dir.path().join(STATE_FILE_NAME);
    std::fs::write(&path, "{").unwrap();
    assert_eq!(refused_over(sweep_before_a_start(dir.path(), None)), path);
    assert_eq!(files(dir.path()), [OF_ANOTHER, OF_THIS_START, STATE_FILE_NAME]);
}

#[skuld::test]
fn an_install_writes_the_record_of_this_start() {
    for (boot, name) in [(Some(this_boot()), OF_THIS_START), (None, STATE_FILE_NAME)] {
        let dir = tempfile::tempdir().unwrap();
        let routing = SystemRouting::new(dir.path().to_path_buf(), None, boot.clone());

        let _routes = installed_guards(&routing);

        assert_eq!(files(dir.path()), [name]);
        let written: Vec<_> = state::files(dir.path(), boot.as_ref())
            .iter()
            .map(state::read)
            .collect();
        assert!(matches!(written[0], state::Found::Records(_)), "{written:?}");
    }
}

/// The sweep before it can have left a route of either.
#[skuld::test]
fn an_install_adds_no_route_beside_a_record_of_this_start_or_of_none() {
    for name in [OF_THIS_START, STATE_FILE_NAME] {
        let dir = tempfile::tempdir().unwrap();
        leave_record_named(dir.path(), name);
        let routing = SystemRouting::new(dir.path().to_path_buf(), None, Some(this_boot()));

        let (error, ran) = super::routing_unreadable_tests::install_with(&routing);

        let error = error.expect("refused");
        assert!(error.contains("an earlier session left"), "{name}: {error}");
        assert!(!ran, "{name}");
    }
}

#[skuld::test]
fn a_record_is_known_by_its_name() {
    let table = [
        (OF_THIS_START, Some("134122-this")),
        (
            "bridge-routes.D5C7A9E0-0000-4B1A-9C55-0123456789AB.json",
            Some("D5C7A9E0-0000-4B1A-9C55-0123456789AB"),
        ),
        (STATE_FILE_NAME, None),
        ("bridge-routes..json", None),
        ("bridge-routes.1.2.json", None),
        ("bridge-routes.1 2.json", None),
        ("bridge-routes.1.json.set-aside", None),
        (".bridge-routes.1.json.42.0.tmp", None),
        ("bridge-dns.1.json", None),
    ];
    for (name, boot) in table {
        let named = state::start_named_by(std::ffi::OsStr::new(name));
        assert_eq!(named.as_ref().map(BootId::as_str), boot, "{name}");
    }
}

/// What the log file gets of a start of the bridge that has been told of no server yet.
#[skuld::test]
fn a_recovery_logs_no_server_address() {
    for name in [OF_THIS_START, STATE_FILE_NAME, OF_ANOTHER] {
        let dir = tempfile::tempdir().unwrap();
        leave_record_named(dir.path(), name);
        let file = garter::test_utils::WaitableWriter::new();
        let writer = file.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || util::redact::RedactingWriter::new(writer.clone()))
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish();
        {
            let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
            deleted_by_a_recovery(dir.path(), Some(&this_boot()));
        }

        let log = file.snapshot();
        assert!(log.contains("starting route recovery"), "{name}: {log}");
        assert!(!log.contains(&server().to_string()), "{name}: {log}");
    }
}
