//! Which start of the computer a route record is from, by its name, and what that makes of it: a restart empties the
//! route table, so a route that an earlier start's record names is another program's.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use super::routing_tests::{installed_guards, V4_LOW};
use super::routing_unreadable_tests::{leave_record, logs_of, unreadable_records, WritesLeft};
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
    leave_record_to(dir, name, "1.2.3.4");
}

/// [`leave_record_named`] of a session to `server`.
fn leave_record_to(dir: &Path, name: &str, server: &str) {
    // `leave_record` has one name for it, which may be taken in `dir`.
    let elsewhere = tempfile::tempdir().unwrap();
    let record = state::RouteState {
        server_ip: server.parse().unwrap(),
        ..leave_record(elsewhere.path(), NAMED.to_vec())
    };
    state::write(&state::RouteFile::named(dir, name.to_owned()), &record, None).unwrap();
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

/// The record with the name `name`, which must be readable.
fn record_named(dir: &Path, name: &str) -> state::RouteState {
    match state::read(&state::RouteFile::named(dir, name.to_owned())) {
        state::Found::Records(record) => record,
        other => panic!("{name}: {other:?}"),
    }
}

/// The sweep before a start of a tunnel, where a delete of a route in `stays` is not confirmed. Answers each route whose
/// delete ran, too.
fn sweep_where(dir: &Path, stays: &[RouteId]) -> (Result<(), RoutingError>, Vec<RouteId>) {
    let deleted = RefCell::new(Vec::new());
    let runner = |cmd: &RouteCommand, _: BestEffortPhase| {
        deleted.borrow_mut().push(cmd.id);
        match stays.contains(&cmd.id) {
            true => Err(CommandFailure::Exit(1)),
            false => Ok(()),
        }
    };
    let answer = sweep_records(dir, None, Some(&this_boot()), &runner);
    (answer, deleted.into_inner())
}

fn left_over(answer: Result<(), RoutingError>) -> Vec<RouteId> {
    match answer {
        Err(RoutingError::LeftoverRoutes(left)) => left.routes,
        other => panic!("not refused over a leftover route: {other:?}"),
    }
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

/// After a crash and a restart of the service, or a power-on that kept the kernel.
#[skuld::test]
fn a_record_of_this_start_or_of_none_is_cleaned_up() {
    for name in [OF_THIS_START, STATE_FILE_NAME] {
        let dir = tempfile::tempdir().unwrap();
        leave_record_named(dir.path(), name);

        assert_eq!(deleted_by_a_recovery(dir.path(), Some(&this_boot())), NAMED, "{name}");

        assert_eq!(files(dir.path()), [""; 0], "{name}");
    }
}

/// A second delete would take what another program put there after the first.
#[skuld::test]
fn a_route_that_two_records_name_is_deleted_once() {
    let dir = tempfile::tempdir().unwrap();
    leave_record_named(dir.path(), OF_THIS_START);
    leave_record_named(dir.path(), STATE_FILE_NAME);

    let (answer, deleted) = sweep_where(dir.path(), &[V4_LOW]);

    assert_eq!(deleted, NAMED);
    assert_eq!(left_over(answer), [V4_LOW]);
    for name in [OF_THIS_START, STATE_FILE_NAME] {
        assert_eq!(record_named(dir.path(), name).installed, [V4_LOW], "{name}");
    }

    let (answer, deleted) = sweep_where(dir.path(), &[]);
    assert!(answer.is_ok(), "{answer:?}");
    assert_eq!(deleted, [V4_LOW]);
    assert_eq!(files(dir.path()), [""; 0]);
}

/// Another program holds `bridge-routes.json` open: it can be read and not replaced. A route that it names would stay in
/// it after a delete, and a later sweep would delete what another program had put there.
#[skuld::test]
fn a_record_that_cannot_be_rewritten_keeps_its_routes_and_the_other_is_cleaned_up() {
    let dir = tempfile::tempdir().unwrap();
    leave_record_to(dir.path(), OF_THIS_START, "198.51.100.7");
    leave_record_named(dir.path(), STATE_FILE_NAME);
    let own = record_named(dir.path(), OF_THIS_START);
    let held = record_named(dir.path(), STATE_FILE_NAME);
    let records = [
        state::own_file(dir.path(), Some(&this_boot())),
        state::RouteFile::with_fs(dir.path(), Arc::new(WritesLeft(AtomicUsize::new(0)))),
    ];
    let deleted = RefCell::new(Vec::new());

    let answer = sweep(&records, None, &|cmd: &RouteCommand, _: BestEffortPhase| {
        deleted.borrow_mut().push(cmd.clone());
        Ok(())
    });

    assert!(matches!(answer, Err(RoutingError::RecordNotWritten(_))), "{answer:?}");
    // Both name the split, and only this start's record the bypass to its server.
    assert_eq!(deleted.into_inner(), [RouteId::ServerBypass.teardown(&own).unwrap()]);
    assert_eq!(record_named(dir.path(), OF_THIS_START).installed, [V4_LOW]);
    assert_eq!(record_named(dir.path(), STATE_FILE_NAME), held);

    // Once it can be written, each route that is left is deleted once.
    let (answer, deleted) = sweep_where(dir.path(), &[]);
    assert!(answer.is_ok(), "{answer:?}");
    assert_eq!(deleted, [V4_LOW, RouteId::ServerBypass]);
    assert_eq!(files(dir.path()), [""; 0]);
}

/// A restart removes a record of this start, so the advice for a leftover route covers one that cannot be read. The
/// record that names no start is there after a restart, under another name: a person has to delete it first.
#[skuld::test]
fn a_leftover_route_comes_with_the_unreadable_record_of_no_start() {
    for (readable, unreadable, told) in [
        (OF_THIS_START, STATE_FILE_NAME, true),
        (STATE_FILE_NAME, OF_THIS_START, false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        leave_record_named(dir.path(), readable);
        std::fs::write(dir.path().join(unreadable), "{").unwrap();

        let (answer, _) = sweep_where(dir.path(), &[V4_LOW]);

        let Err(RoutingError::LeftoverRoutes(left)) = answer else {
            panic!("{unreadable}: not refused over a leftover route: {answer:?}");
        };
        assert_eq!(left.routes, [V4_LOW], "{unreadable}");
        assert_eq!(
            left.unreadable_record,
            told.then(|| dir.path().join(unreadable).into_boxed_path()),
            "{unreadable}"
        );
        assert_eq!(files(dir.path()), [OF_THIS_START, STATE_FILE_NAME], "{unreadable}");
    }
}

#[skuld::test]
fn the_bypasses_of_two_servers_are_two_routes() {
    let dir = tempfile::tempdir().unwrap();
    leave_record_named(dir.path(), OF_THIS_START);
    leave_record_to(dir.path(), STATE_FILE_NAME, "198.51.100.7");

    let (answer, deleted) = sweep_where(dir.path(), &[]);

    assert!(answer.is_ok(), "{answer:?}");
    assert_eq!(deleted, [V4_LOW, RouteId::ServerBypass, RouteId::ServerBypass]);
    assert_eq!(files(dir.path()), [""; 0]);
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

/// Routes that the readable record names may still be in the table, and nothing else tells of them.
#[skuld::test]
fn an_unreadable_record_of_no_start_replaces_no_readable_one_of_this_start() {
    let dir = tempfile::tempdir().unwrap();
    let (own, of_no_start) = (dir.path().join(OF_THIS_START), dir.path().join(STATE_FILE_NAME));
    leave_record_named(dir.path(), OF_THIS_START);
    std::fs::write(&of_no_start, "{").unwrap();

    let (answer, _) = sweep_where(dir.path(), &NAMED);

    assert_eq!(left_over(answer), NAMED);
    assert_eq!(files(dir.path()), [OF_THIS_START, STATE_FILE_NAME]);
    assert_eq!(record_named(dir.path(), OF_THIS_START).installed, NAMED);
    assert_eq!(std::fs::read_to_string(&of_no_start).unwrap(), "{");

    // Once they are gone, the name is free.
    let (answer, deleted) = sweep_where(dir.path(), &[]);

    assert_eq!(refused_over(answer), own);
    assert_eq!(deleted, NAMED);
    assert_eq!(files(dir.path()), [OF_THIS_START]);
    assert_eq!(std::fs::read_to_string(&own).unwrap(), "{");
}

/// The system told the start to one bridge and not to the next. Were both kept, clearing them would take two restarts.
#[skuld::test]
fn an_unreadable_record_of_no_start_replaces_an_unreadable_one_of_this_start() {
    for (what, bytes) in unreadable_records() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(OF_THIS_START), bytes).unwrap();
        std::fs::write(dir.path().join(STATE_FILE_NAME), "{").unwrap();

        refused_over(sweep_before_a_start(dir.path(), Some(&this_boot())));

        assert_eq!(files(dir.path()), [OF_THIS_START], "{what}");
        let kept = std::fs::read_to_string(dir.path().join(OF_THIS_START)).unwrap();
        assert_eq!(kept, "{", "{what}");
    }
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

#[skuld::test]
fn with_this_start_unknown_one_warning_names_the_records_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    leave_record_named(dir.path(), STATE_FILE_NAME);
    let warnings_of_a_recovery = || {
        let logs = logs_of(|| drop(deleted_by_a_recovery(dir.path(), None)));
        let about = logs.lines().filter(|line| line.contains("start of the computer"));
        about.map(str::to_owned).collect::<Vec<_>>()
    };
    assert_eq!(warnings_of_a_recovery(), [""; 0]);

    leave_record_named(dir.path(), OF_ANOTHER);
    std::fs::write(dir.path().join(OF_THIS_START), "{").unwrap();

    let warnings = warnings_of_a_recovery();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    for name in [OF_ANOTHER, OF_THIS_START] {
        assert!(warnings[0].contains(name), "{warnings:?}");
    }
}

/// What the log file gets of a start of the bridge that has been told of no server yet. Each case has a server that no
/// other test names: an address that one sweep hides stays hidden in the whole process.
#[skuld::test]
fn a_recovery_logs_no_server_address() {
    for (name, server) in [
        (OF_THIS_START, "198.51.100.81"),
        (STATE_FILE_NAME, "198.51.100.82"),
        (OF_ANOTHER, "198.51.100.83"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        leave_record_to(dir.path(), name, server);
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
        assert!(!log.contains(server), "{name}: {log}");
    }
}
