//! A route record this release cannot read is the only evidence of what an
//! earlier run left in the routing table: it is never acted on, never
//! overwritten, never deleted, and every path that reads it says so by name.
//!
//! Expected values are hand-written bytes and literal paths, not what the
//! loader returns.

use std::cell::{Cell, RefCell};
use std::mem::ManuallyDrop;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::routing_tests::{argv_of, recorded_luids, tun, V4_LOW};
use super::state::STATE_FILE_NAME;
use super::*;
use crate::gateway::GatewayInfo;

// Fixtures ============================================================================================================

fn server() -> IpAddr {
    "1.2.3.4".parse().unwrap()
}

fn gateway() -> ServerRoute {
    ServerRoute::NeedsBypass(GatewayInfo {
        next_hop: gateway::NextHop::Via("192.168.1.1".parse().unwrap()),
        interface_name: "en0".into(),
        interface_index: 1,
        #[cfg(target_os = "windows")]
        interface_luid: 1 << 24,
        ipv4_available: true,
        ipv6_available: true,
    })
}

/// A schema-5 record with one key from the future.
const WITH_UNKNOWN_FIELD: &str = r#"{
  "version": 5,
  "tun_name": "hole-tun",
  "server_ip": "9.9.9.9",
  "interface_name": "en0",
  "original_gateway": "192.168.1.1",
  "route_form": "via",
  "luids": {"tun": 7, "uplink": 6},
  "installed": ["server-bypass"],
  "stale": [],
  "from_the_future": true
}"#;

/// Written by a release newer than this one; carries the server address.
const NEWER: &str = r#"{"version": 6, "server_ip": "203.0.113.42", "tun_name": "hole-tun", "routes": []}"#;

/// Each a file this release cannot read as a record.
const CORRUPT: [(&str, &str); 7] = [
    ("not json", "not json { ."),
    (
        "wrong shape for its version",
        r#"{"version": 4, "server_ip": "203.0.113.42"}"#,
    ),
    ("version zero", r#"{"version": 0, "server_ip": "203.0.113.42"}"#),
    ("version is a string", r#"{"version": "203.0.113.42"}"#),
    // The record's folder may be the user's, and the bridge deletes each split a record names.
    (
        "a default route as a split",
        r#"{"version": 5, "tun_name": "hole-tun", "server_ip": "203.0.113.42", "interface_name": "en0",
            "original_gateway": "192.168.1.1", "route_form": "via", "installed": [{"split": "0.0.0.0/0"}],
            "stale": []}"#,
    ),
    (
        "a split no release installs",
        r#"{"version": 5, "tun_name": "hole-tun", "server_ip": "203.0.113.42", "interface_name": "en0",
            "original_gateway": "192.168.1.1", "route_form": "via", "installed": [{"split": "10.0.0.0/8"}],
            "stale": []}"#,
    ),
    (
        "a split no release installs, in a stale group",
        r#"{"version": 5, "tun_name": "hole-tun", "server_ip": "203.0.113.42", "interface_name": "en0",
            "original_gateway": "192.168.1.1", "route_form": "via", "installed": [{"split": "0.0.0.0/1"}],
            "stale": [{"tun_name": "hole-tun", "server_ip": "203.0.113.42", "interface_name": "en1",
                       "original_gateway": "192.168.1.1", "route_form": "via", "installed": [{"split": "10.0.0.0/8"}]}]}"#,
    ),
];

/// Every unreadable record the tests below must treat alike.
fn unreadable_records() -> Vec<(&'static str, &'static str)> {
    std::iter::once(("newer", NEWER)).chain(CORRUPT).collect()
}

fn write_record(dir: &Path, bytes: &str) -> PathBuf {
    let path = dir.join(STATE_FILE_NAME);
    std::fs::write(&path, bytes).unwrap();
    path
}

/// Runs `body` with this thread's `tracing` output at `level` and above
/// captured.
pub(crate) fn logs_at(level: tracing_subscriber::filter::LevelFilter, body: impl FnOnce()) -> String {
    use tracing_subscriber::layer::{Layer, SubscriberExt};
    let writer = garter::test_utils::WaitableWriter::new();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_filter(level),
    );
    {
        let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
        body();
    }
    writer.snapshot()
}

pub(crate) fn logs_of(body: impl FnOnce()) -> String {
    logs_at(tracing_subscriber::filter::LevelFilter::WARN, body)
}

/// Only ERROR: a record that needs a person to move or remove it.
fn errors_of(body: impl FnOnce()) -> String {
    logs_at(tracing_subscriber::filter::LevelFilter::ERROR, body)
}

// install =============================================================================================================

/// `install_with` over whatever record `dir` holds, with runners that note
/// being called. Returns the error text (`None` when the install succeeded)
/// and whether any route command ran.
fn install_over(dir: &Path) -> (Option<String>, bool) {
    let ran = Cell::new(false);
    let routing = SystemRouting::new(dir.to_path_buf(), None);
    let result = routing.install_with(
        &Arc::downgrade(&tun("hole-tun")),
        server(),
        &gateway(),
        |_, _| {
            ran.set(true);
            Err(CommandFailure::Exit(1))
        },
        |_, _| {
            ran.set(true);
            Ok(())
        },
    );
    match result {
        Ok(routes) => {
            // The guards' drops run real route commands.
            std::mem::forget(routes);
            (None, ran.get())
        }
        Err(e) => {
            // A bypass guard's drop would run a real route command too.
            std::mem::forget(e.bypass);
            (Some(e.error.to_string()), ran.get())
        }
    }
}

fn assert_install_refused(dir: &Path, path: &Path, bytes: &str, what: &str) {
    let (error, ran) = install_over(dir);
    let error = error.unwrap_or_else(|| panic!("{what}: an install over an unreadable record must fail"));
    assert!(
        error.contains(&path.display().to_string()),
        "{what}: the error must name the record: {error}"
    );
    assert!(
        !error.contains("203.0.113.42"),
        "{what}: the error must not echo the record: {error}"
    );
    assert!(!ran, "{what}: no route command may run over an unreadable record");
    assert_eq!(
        std::fs::read_to_string(path).unwrap(),
        bytes,
        "{what}: the record must be left as it was"
    );
}

#[skuld::test]
fn install_over_a_newer_route_record_fails_naming_the_path_and_leaves_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_record(dir.path(), NEWER);
    assert_install_refused(dir.path(), &path, NEWER, "newer");
}

#[skuld::test]
fn install_over_a_corrupt_route_record_fails_naming_the_path_and_leaves_it() {
    for (what, bytes) in CORRUPT {
        let dir = tempfile::tempdir().unwrap();
        let path = write_record(dir.path(), bytes);
        assert_install_refused(dir.path(), &path, bytes, what);
    }
}

#[skuld::test]
fn install_sweeps_a_leftover_record_that_has_an_unknown_field() {
    let dir = tempfile::tempdir().unwrap();
    write_record(dir.path(), WITH_UNKNOWN_FIELD);
    let swept = RefCell::new(Vec::new());
    let routing = SystemRouting::new(dir.path().to_path_buf(), None);

    // Disarmed: the guards' drops run real route commands.
    let result = ManuallyDrop::new(routing.install_with(
        &Arc::downgrade(&tun("hole-tun")),
        server(),
        &gateway(),
        |_, _| Err(CommandFailure::Exit(1)),
        |cmd, _| {
            let argv = &argv_of(&cmd.op);
            swept.borrow_mut().push(argv.join(" "));
            Ok(())
        },
    ));

    assert!(result.is_err(), "the setup runner fails on purpose");
    assert!(
        swept.borrow().iter().any(|cmd| cmd.contains("9.9.9.9")),
        "the leftover's bypass route must be swept, got {:?}",
        swept.borrow()
    );
}

// recovery ============================================================================================================

/// Recovery over `dir`, with a runner that notes its commands. Returns them
/// and whether the cover step was reached.
fn recover_over(dir: &Path) -> (Vec<String>, bool) {
    let commands = RefCell::new(Vec::new());
    let cover_reached = Cell::new(false);
    recover_routes_with(
        dir,
        None,
        |cmd, _| {
            commands.borrow_mut().push(argv_of(&cmd.op).join(" "));
            Ok(())
        },
        |_, _| {},
        || failclosed::lockdown_state::Intent::Off,
        || CoverPresence::Absent,
        |_lock, _| cover_reached.set(true),
    );
    (commands.into_inner(), cover_reached.get())
}

#[skuld::test]
fn recovery_over_an_unreadable_route_record_logs_the_path_and_leaves_it() {
    for (what, bytes) in unreadable_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_record(dir.path(), bytes);

        let mut outcome = (Vec::new(), false);
        let logs = logs_of(|| outcome = recover_over(dir.path()));
        let (commands, cover_reached) = outcome;

        assert!(
            logs.contains(&path.display().to_string()),
            "{what}: the log must name the record: {logs}"
        );
        assert!(
            !logs.contains("203.0.113.42"),
            "{what}: the log must not echo the record: {logs}"
        );
        assert!(commands.is_empty(), "{what}: no route command may run: {commands:?}");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            bytes,
            "{what}: the record must be left as it was"
        );
        assert!(
            cover_reached,
            "{what}: an unreadable route record must not stop the cover's own recovery"
        );
    }
}

#[skuld::test]
fn recovery_acts_on_a_route_record_that_has_an_unknown_field() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_record(dir.path(), WITH_UNKNOWN_FIELD);

    let (commands, _) = recover_over(dir.path());

    assert!(
        commands.iter().any(|cmd| cmd.contains("9.9.9.9")),
        "the record's bypass route must be deleted, got {commands:?}"
    );
    assert!(!path.exists(), "a fully drained record is cleared");
}

// The route to the server =============================================================================================

/// Reads the route to the server over `dir`'s record. Returns the answer, and whether a route command or the lookup ran.
fn read_server_route(dir: &Path) -> (Result<ServerRoute, RoutingError>, bool) {
    let ran = Cell::new(false);
    let answer = SystemRouting::new(dir.to_path_buf(), None).default_gateway_with(
        server(),
        |_, _| {
            ran.set(true);
            Ok(())
        },
        |_| {
            ran.set(true);
            Ok(gateway())
        },
    );
    (answer, ran.get())
}

fn assert_server_route_refused(dir: &Path, path: &Path, what: &str) {
    let (answer, ran) = read_server_route(dir);
    assert!(
        matches!(&answer, Err(RoutingError::StateUnreadable { path: named }) if named == path),
        "{what}: {answer:?}"
    );
    assert!(!ran, "{what}: no route is deleted or looked up");
}

#[skuld::test]
fn the_server_route_is_not_read_over_an_unreadable_record() {
    for (what, bytes) in unreadable_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_record(dir.path(), bytes);

        assert_server_route_refused(dir.path(), &path, what);

        assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes, "{what}");
    }
}

#[skuld::test]
fn the_server_route_is_not_read_over_a_record_whose_read_fails() {
    let dir = tempfile::tempdir().unwrap();
    let path = record_that_is_a_directory(dir.path());

    assert_server_route_refused(dir.path(), &path, "a directory");

    assert!(path.is_dir());
}

/// A record that can be read, and neither written nor removed.
struct ReadOnlyRecord;

impl util::versioned_file::Fs for ReadOnlyRecord {
    fn publish(&self, _staged: util::dir::Staged<'_>) -> std::io::Result<()> {
        Err(std::io::ErrorKind::PermissionDenied.into())
    }

    fn remove_file(&self, _dir: &util::dir::Dir, _name: &std::ffi::OsStr) -> std::io::Result<()> {
        Err(std::io::ErrorKind::PermissionDenied.into())
    }
}

/// The record still names the routes that were just deleted, so the install would delete them again, and by then
/// another program may hold them.
#[skuld::test]
fn a_record_that_cannot_be_cleared_of_the_deleted_routes_ends_the_start_before_the_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let record = state::RouteState {
        installed: vec![V4_LOW],
        ..persisted_with_no_routes()
    };
    state::write(&state::file(dir.path()), &record, None).unwrap();
    let path = dir.path().join(STATE_FILE_NAME);
    let recorded = std::fs::read_to_string(&path).unwrap();
    let looked_up = Cell::new(false);

    let answer = SystemRouting::new(dir.path().to_path_buf(), None)
        .with_record_fs(Arc::new(ReadOnlyRecord))
        .default_gateway_with(
            server(),
            |_, _| Ok(()),
            |_| {
                looked_up.set(true);
                Ok(gateway())
            },
        );

    match answer {
        Err(RoutingError::RouteSetup(text)) => {
            assert_eq!(text, "the route record could not be written (permission denied)");
        }
        other => panic!("{other:?}"),
    }
    assert!(!looked_up.get());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), recorded);
}

/// A record that can be read and written, and not removed: another program has the file open.
struct HeldRecord;

impl util::versioned_file::Fs for HeldRecord {
    fn remove_file(&self, _dir: &util::dir::Dir, _name: &std::ffi::OsStr) -> std::io::Result<()> {
        Err(std::io::ErrorKind::PermissionDenied.into())
    }
}

#[skuld::test]
fn a_record_that_names_no_route_any_more_ends_no_start_when_it_cannot_be_removed() {
    let dir = tempfile::tempdir().unwrap();
    let record = state::RouteState {
        installed: vec![V4_LOW],
        ..persisted_with_no_routes()
    };
    state::write(&state::file(dir.path()), &record, None).unwrap();
    let deleted = Cell::new(0);

    let answer = SystemRouting::new(dir.path().to_path_buf(), None)
        .with_record_fs(Arc::new(HeldRecord))
        .default_gateway_with(
            server(),
            |_, _| {
                deleted.set(deleted.get() + 1);
                Ok(())
            },
            |_| Ok(gateway()),
        );

    assert!(answer.is_ok(), "{answer:?}");
    assert_eq!(deleted.get(), 1);
    let left = state::load(dir.path())
        .into_actionable()
        .unwrap()
        .expect("the record's file stays");
    assert_eq!(left.installed, []);
    assert!(left.stale.is_empty());
}

// A read that fails (as opposed to a record that cannot be read) ======================================================
//
// Read failures (I/O error), as opposed to unreadable bytes.

/// A file system whose reads are all denied; links and publishes are real.
struct DeniedRead;

impl util::versioned_file::Fs for DeniedRead {
    fn read(&self, _dir: &util::dir::ReadDir, _name: &std::ffi::OsStr) -> std::io::Result<Vec<u8>> {
        Err(std::io::ErrorKind::PermissionDenied.into())
    }
}

/// A directory where the record's file should be: every read of it fails.
fn record_that_is_a_directory(dir: &Path) -> PathBuf {
    let path = dir.join(STATE_FILE_NAME);
    std::fs::create_dir(&path).unwrap();
    path
}

#[skuld::test]
fn install_over_a_record_whose_read_fails_fails_naming_the_path_and_leaves_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = record_that_is_a_directory(dir.path());

    let (error, ran) = install_over(dir.path());

    let error = error.expect("an install over a record it cannot read must fail");
    assert!(error.contains(&path.display().to_string()), "{error}");
    assert!(!ran, "no route command may run over a record that cannot be read");
    assert!(path.is_dir(), "the record must be left as it was");
}

#[skuld::test]
fn recovery_over_a_record_whose_read_fails_logs_the_path_and_leaves_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = record_that_is_a_directory(dir.path());

    let mut outcome = (Vec::new(), false);
    let logs = errors_of(|| outcome = recover_over(dir.path()));
    let (commands, cover_reached) = outcome;

    assert!(logs.contains(&path.display().to_string()), "{logs}");
    assert!(commands.is_empty(), "no route command may run: {commands:?}");
    assert!(path.is_dir(), "the record must be left as it was");
    assert!(
        cover_reached,
        "an unreadable route record must not stop the cover's own recovery"
    );
}

fn persisted_with_no_routes() -> state::RouteState {
    state::RouteState {
        tun_name: "hole-tun".into(),
        server_ip: server(),
        interface_name: "en0".into(),
        original_gateway: None,
        route_form: state::RouteForm::Via,
        luids: recorded_luids(),
        installed: Vec::new(),
        stale: Vec::new(),
    }
}

/// The record turned unreadable after the sweep read it.
#[skuld::test]
fn a_checkpoint_over_a_record_whose_read_fails_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_record(dir.path(), WITH_UNKNOWN_FIELD);
    let file = state::RouteFile::with_fs(dir.path(), std::sync::Arc::new(DeniedRead));
    let persisted = persisted_with_no_routes();

    let mut result = Ok(());
    let logs = logs_of(|| {
        result = checkpoint_installed(&persisted, &file, None, &[V4_LOW]);
    });

    let failure = result.expect_err("the record must not be overwritten");
    assert!(
        matches!(&failure, CheckpointFailure::RecordUnreadable { path: named } if *named == path),
        "{failure:?}"
    );
    let error = failure.to_string();
    assert!(!error.contains(&dir.path().display().to_string()), "{error}");
    assert!(logs.contains(STATE_FILE_NAME), "{logs}");
    assert!(
        !logs.contains(&dir.path().display().to_string()),
        "the log names the file, not its folder: {logs}"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), WITH_UNKNOWN_FIELD);
}

/// Reads nothing the first time (the sweep finds no record), then fails every
/// read: the record turned unreadable between the sweep and the first checkpoint.
struct DeniedAfterFirstRead(AtomicBool);

impl util::versioned_file::Fs for DeniedAfterFirstRead {
    fn read(&self, _dir: &util::dir::ReadDir, _name: &std::ffi::OsStr) -> std::io::Result<Vec<u8>> {
        if self.0.swap(true, Ordering::SeqCst) {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        Err(std::io::ErrorKind::NotFound.into())
    }
}

/// A checkpoint refused mid-install is the record's fault, not the route
/// command's: it fails the install as `StateUnreadable`, before any command ran.
#[skuld::test]
fn a_checkpoint_refused_mid_install_fails_the_install_as_state_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    // A record is at the name, so the failed read is on a file that is there.
    let path = write_record(dir.path(), NEWER);
    let routing = SystemRouting::new(dir.path().to_path_buf(), None)
        .with_record_fs(Arc::new(DeniedAfterFirstRead(AtomicBool::new(false))));
    let ran = Cell::new(false);

    let result = routing.install_with(
        &Arc::downgrade(&tun("hole-tun")),
        server(),
        &gateway(),
        |_, _| {
            ran.set(true);
            Ok(())
        },
        |_, _| Ok(()),
    );

    match result {
        Err(InstallFailure {
            error: RoutingError::StateUnreadable { path: named },
            bypass: None,
        }) => assert_eq!(named, path),
        Err(other) => {
            let error = other.error;
            // A bypass guard's drop would run a real route command.
            let held_bypass = other.bypass.map(std::mem::forget).is_some();
            panic!("expected StateUnreadable with no bypass, got: {error:?}, holding a bypass: {held_bypass}");
        }
        Ok(routes) => {
            std::mem::forget(routes);
            panic!("an install whose record turned unreadable must fail");
        }
    }
    assert!(!ran.get(), "no route command may run once the checkpoint is refused");
}

#[skuld::test]
fn teardown_over_a_record_whose_read_fails_leaves_it_and_names_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_record(dir.path(), WITH_UNKNOWN_FIELD);
    let routing = SystemRouting::new(dir.path().to_path_buf(), None).with_record_fs(std::sync::Arc::new(DeniedRead));
    let mut persisted = persisted_with_no_routes();
    persisted.original_gateway = Some("192.168.1.1".parse().unwrap());

    let logs = logs_of(|| {
        // The delete is not confirmed, so the route would stay recorded.
        routing.rollback_and_record(&[V4_LOW], persisted, vec![RouteId::ServerBypass], |_, _| {
            Err(CommandFailure::Exit(1))
        });
    });

    assert!(logs.contains(STATE_FILE_NAME), "{logs}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), WITH_UNKNOWN_FIELD);
}

#[skuld::test]
fn a_checkpoint_over_a_record_that_turned_unreadable_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_record(dir.path(), NEWER);
    let persisted = persisted_with_no_routes();

    let mut result = Ok(());
    let logs = logs_of(|| {
        result = checkpoint_installed(&persisted, &state::file(dir.path()), None, &[V4_LOW]);
    });

    let failure = result.expect_err("the record must not be overwritten");
    assert!(
        matches!(&failure, CheckpointFailure::RecordUnreadable { path: named } if *named == path),
        "{failure:?}"
    );
    let error = failure.to_string();
    assert!(!error.contains(&dir.path().display().to_string()), "{error}");
    assert!(logs.contains(STATE_FILE_NAME), "{logs}");
    assert!(
        !logs.contains(&dir.path().display().to_string()),
        "the log names the file, not its folder: {logs}"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), NEWER);
}

/// `tempfile` names the temp file's path in its error text. A checkpoint that
/// fails creating it must reach a toast without that path, and reach the log
/// with it.
#[skuld::test]
fn a_checkpoint_that_could_not_be_written_reaches_the_toast_without_a_path() {
    let missing = tempfile::tempdir().unwrap().path().join("somebody-private");
    let io_error = tempfile::Builder::new()
        .prefix(".bridge-routes.json.")
        .tempfile_in(&missing)
        .map(|_| ())
        .unwrap_err();
    assert!(
        io_error.to_string().contains("somebody-private"),
        "premise: tempfile's error names the path: {io_error}"
    );
    let kind = io_error.kind();
    let record = missing.join(STATE_FILE_NAME);
    let mut failure = None;
    let logs = errors_of(|| {
        failure = Some(checkpoint_failure(StoreError::Io(io_error), &record));
    });

    let toast = RoutingError::from(SetupFailure::Checkpoint(failure.unwrap())).redacted();
    assert_eq!(
        toast,
        format!("route setup failed: the route record could not be written ({kind})")
    );
    assert!(!toast.contains("somebody-private"), "{toast}");
    assert!(logs.contains("somebody-private"), "the full error is logged: {logs}");
}

// What each site makes of a removal ===================================================================================
//
// A site that has just emptied the record expects it gone. `Kept` means it
// cannot be read now, so the site says so at ERROR and names the path; `Gone`
// is silent.

/// The guards come back disarmed: their drops run real route commands.
fn routes_over(
    record_file: state::RouteFile,
    installed: Vec<RouteId>,
) -> ManuallyDrop<InstalledRoutes<SystemSplitRoutes, SystemServerBypass>> {
    ManuallyDrop::new(InstalledRoutes::over(
        Arc::new(record_file),
        None,
        state::RouteState {
            original_gateway: Some("192.168.1.1".parse().unwrap()),
            installed,
            ..persisted_with_no_routes()
        },
    ))
}

/// Tears `routes` down, splits then bypass, with a runner that confirms every
/// delete and notes it. Returns the deletes it issued.
fn tear_down(mut routes: ManuallyDrop<InstalledRoutes<SystemSplitRoutes, SystemServerBypass>>) -> Vec<String> {
    let commands = RefCell::new(Vec::new());
    let runner = |cmd: &RouteCommand, _: BestEffortPhase| {
        commands.borrow_mut().push(argv_of(&cmd.op).join(" "));
        Ok(())
    };
    routes.splits.teardown_with(runner);
    if let Some(bypass) = routes.bypass.as_mut() {
        bypass.teardown_with(runner);
    }
    commands.into_inner()
}

fn a_current_record(dir: &Path) -> PathBuf {
    state::write(&state::file(dir), &persisted_with_no_routes(), None).unwrap();
    dir.join(STATE_FILE_NAME)
}

#[skuld::test]
fn teardown_deletes_its_routes_and_leaves_an_unreadable_record_naming_it() {
    for (what, bytes) in unreadable_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_record(dir.path(), bytes);
        let routes = routes_over(state::file(dir.path()), vec![V4_LOW]);

        let mut commands = Vec::new();
        let logs = errors_of(|| commands = tear_down(routes));

        assert!(
            !commands.is_empty(),
            "{what}: the routes this run installed are deleted"
        );
        assert!(logs.contains(&path.display().to_string()), "{what}: {logs}");
        assert!(
            !logs.contains("203.0.113.42"),
            "{what}: the log must not echo the record: {logs}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes, "{what}");
    }
}

#[skuld::test]
fn teardown_leaves_a_record_whose_read_fails_and_names_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_record(dir.path(), WITH_UNKNOWN_FIELD);
    let file = state::RouteFile::with_fs(dir.path(), Arc::new(DeniedRead));
    let routes = routes_over(file, vec![V4_LOW]);

    let logs = errors_of(|| {
        tear_down(routes);
    });

    assert!(logs.contains(&path.display().to_string()), "{logs}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), WITH_UNKNOWN_FIELD);
}

#[skuld::test]
fn teardown_clears_a_record_it_can_read_without_a_word() {
    let dir = tempfile::tempdir().unwrap();
    let path = a_current_record(dir.path());
    let routes = routes_over(state::file(dir.path()), vec![V4_LOW]);

    let logs = errors_of(|| {
        tear_down(routes);
    });

    assert!(!path.exists());
    assert!(!logs.contains(&path.display().to_string()), "{logs}");
}

#[skuld::test]
fn teardown_with_no_record_is_silent() {
    let dir = tempfile::tempdir().unwrap();
    let routes = routes_over(state::file(dir.path()), vec![V4_LOW]);

    let logs = errors_of(|| {
        tear_down(routes);
    });

    assert!(!logs.contains(STATE_FILE_NAME), "{logs}");
}

/// A rollback that confirmed every delete: nothing is left to record.
fn roll_back_everything(routing: &SystemRouting) {
    routing.rollback_and_record(
        &[V4_LOW],
        state::RouteState {
            original_gateway: Some("192.168.1.1".parse().unwrap()),
            ..persisted_with_no_routes()
        },
        Vec::new(),
        |_, _| Ok(()),
    );
}

#[skuld::test]
fn a_rollback_that_drained_everything_leaves_an_unreadable_record_naming_it() {
    for (what, bytes) in unreadable_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_record(dir.path(), bytes);
        let routing = SystemRouting::new(dir.path().to_path_buf(), None);

        let logs = errors_of(|| roll_back_everything(&routing));

        assert!(logs.contains(&path.display().to_string()), "{what}: {logs}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes, "{what}");
    }
}

#[skuld::test]
fn a_rollback_that_drained_everything_leaves_a_record_whose_read_fails_and_names_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_record(dir.path(), WITH_UNKNOWN_FIELD);
    let routing = SystemRouting::new(dir.path().to_path_buf(), None).with_record_fs(Arc::new(DeniedRead));

    let logs = errors_of(|| roll_back_everything(&routing));

    assert!(logs.contains(&path.display().to_string()), "{logs}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), WITH_UNKNOWN_FIELD);
}

#[skuld::test]
fn a_rollback_that_drained_everything_clears_a_record_it_can_read_without_a_word() {
    let dir = tempfile::tempdir().unwrap();
    let path = a_current_record(dir.path());
    let routing = SystemRouting::new(dir.path().to_path_buf(), None);

    let logs = errors_of(|| roll_back_everything(&routing));

    assert!(!path.exists());
    assert!(!logs.contains(&path.display().to_string()), "{logs}");
}

#[skuld::test]
fn a_rollback_with_no_record_is_silent() {
    let dir = tempfile::tempdir().unwrap();
    let routing = SystemRouting::new(dir.path().to_path_buf(), None);

    let logs = errors_of(|| roll_back_everything(&routing));

    assert!(!logs.contains(STATE_FILE_NAME), "{logs}");
}

/// Recovery over a readable `WITH_UNKNOWN_FIELD` record whose first delete runs
/// `during`, to change the file under it. Returns the ERROR log.
fn recover_while(dir: &Path, during: impl Fn()) -> String {
    let first = Cell::new(true);
    errors_of(|| {
        recover_routes_with(
            dir,
            None,
            |_, _| {
                if first.replace(false) {
                    during();
                }
                Ok(())
            },
            |_, _| {},
            || failclosed::lockdown_state::Intent::Off,
            || CoverPresence::Absent,
            |_lock, _| {},
        );
    })
}

#[skuld::test]
fn recovery_names_a_record_that_became_unreadable_under_it_and_leaves_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_record(dir.path(), WITH_UNKNOWN_FIELD);

    let logs = recover_while(dir.path(), || {
        std::fs::write(&path, NEWER).unwrap();
    });

    assert!(logs.contains(&path.display().to_string()), "{logs}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), NEWER);
}

#[skuld::test]
fn recovery_clears_a_record_it_can_read_without_a_word() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_record(dir.path(), WITH_UNKNOWN_FIELD);

    let logs = recover_while(dir.path(), || {});

    assert!(!path.exists());
    assert!(!logs.contains(&path.display().to_string()), "{logs}");
}

#[skuld::test]
fn recovery_is_silent_about_a_record_that_vanished_under_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_record(dir.path(), WITH_UNKNOWN_FIELD);

    let logs = recover_while(dir.path(), || {
        std::fs::remove_file(&path).unwrap();
    });

    assert!(!path.exists());
    assert!(!logs.contains(&path.display().to_string()), "{logs}");
}

// What the install reports ============================================================================================

/// The `Display` of `StateUnreadable` is for the log and names the path; the
/// toast text names the file.
#[skuld::test]
fn a_toast_for_an_unreadable_record_names_the_file_and_not_the_path() {
    let path = PathBuf::from("somebody-private").join(STATE_FILE_NAME);
    let err = RoutingError::StateUnreadable { path: path.clone() };

    assert!(err.to_string().contains(&path.display().to_string()), "{err}");
    assert_eq!(
        err.redacted(),
        "the route record bridge-routes.json cannot be read; it is left as it is, and no route is installed over it"
    );
}

#[skuld::test]
fn a_toast_for_any_other_routing_error_is_its_text() {
    for err in [
        RoutingError::Gateway(crate::gateway::GatewayError::NoDefaultRoute),
        RoutingError::RouteSetup("`route` (command 1 of 5) exited with code 1".into()),
    ] {
        assert_eq!(err.redacted(), err.to_string());
    }
}

/// A checkpoint that could not be written says nothing about the route command
/// that was about to run: no command is named.
#[skuld::test]
fn a_checkpoint_that_could_not_be_written_is_not_blamed_on_a_route_command() {
    let failure = SetupFailure::Checkpoint(CheckpointFailure::Io {
        kind: std::io::ErrorKind::StorageFull,
    });

    match RoutingError::from(failure) {
        RoutingError::RouteSetup(text) => {
            assert_eq!(text, "the route record could not be written (no storage space)");
        }
        other => panic!("expected RouteSetup, got: {other}"),
    }
}

#[skuld::test]
fn a_failed_route_command_is_reported_as_that_command() {
    let failure = SetupFailure::Command(RouteCommandError {
        id: V4_LOW,
        program: "route".into(),
        index: 0,
        total: 9,
        failure: CommandFailure::Exit(1),
    });

    match RoutingError::from(failure) {
        RoutingError::RouteSetup(text) => assert_eq!(text, "`route` (command 1 of 9) exited with code 1"),
        other => panic!("expected RouteSetup, got: {other}"),
    }
}

#[skuld::test]
fn a_refused_checkpoint_over_an_unreadable_record_is_reported_as_that_record() {
    let path = PathBuf::from("somewhere").join(STATE_FILE_NAME);
    let failure = SetupFailure::Checkpoint(CheckpointFailure::RecordUnreadable { path: path.clone() });

    match RoutingError::from(failure) {
        RoutingError::StateUnreadable { path: named } => assert_eq!(named, path),
        other => panic!("expected StateUnreadable, got: {other}"),
    }
}
