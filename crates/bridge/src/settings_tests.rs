use super::*;
use futures::FutureExt;
use hole_common::config::{FilterAction, FilterRule, MatchType, ServerEntry, StartupBehavior};
use hole_common::protocol::ServerTestOutcome;
use hole_common::settings::{Loss, RuleId, StoredRule};
use std::ffi::OsStr;
use std::num::NonZeroU16;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Barrier;
use util::dir::{ReadDir, Staged};
use util::versioned_file::Fs;

use crate::connection::connection_tests::lasting_quiet;
use crate::connection::{self, Connection};
use crate::test_support::log_capture::VecWriter;

const SECRET_ADDR: &str = "vpn.secret.example";
const SECRET_PW: &str = "hunter2-secret";

// Fixtures ============================================================================================================

fn server(id: &str) -> ServerEntry {
    ServerEntry {
        id: id.to_owned(),
        name: format!("server {id}"),
        server: format!("{id}.{SECRET_ADDR}").as_str().into(),
        server_port: 8388,
        method: "aes-256-gcm".to_owned(),
        password: SECRET_PW.to_owned().into(),
        plugin: None,
        plugin_opts: None,
        validation: None,
    }
}

fn rule(id: &str) -> StoredRule {
    StoredRule {
        id: RuleId(id.to_owned()),
        rule: FilterRule {
            address: "example.com".to_owned(),
            matching: MatchType::Exactly,
            action: FilterAction::Block,
        },
    }
}

fn add_rule(id: &str) -> SettingsChange {
    let StoredRule { id, rule } = rule(id);
    SettingsChange::AddRule { id, rule }
}

fn port(port: u16) -> NonZeroU16 {
    NonZeroU16::new(port).unwrap()
}

fn validation() -> ValidationState {
    let outcome = ServerTestOutcome::Reachable { latency_ms: 12 };
    serde_json::from_value(serde_json::json!({ "tested_at": "2026-12-24T00:00:00Z", "outcome": outcome })).unwrap()
}

/// A bridge that starts over `state_dir`.
fn store(state_dir: &Path) -> SettingsStore {
    SettingsStore::new(state_dir, None)
}

/// One change, by a bridge of its own.
fn apply_change(state_dir: &Path, change: SettingsChange) -> Result<SettingsView, ChangeError> {
    store(state_dir).apply_change(change).map(|applied| applied.view)
}

/// What a bridge that starts now reads.
fn read(state_dir: &Path) -> (Revision, SystemSettings) {
    parts(&store(state_dir).settings())
}

fn parts(settings: &Settings) -> (Revision, SystemSettings) {
    match settings {
        Settings::Read { revision, settings, .. } => (revision.clone(), settings.clone()),
        unread => panic!("the settings are not read: {unread:?}"),
    }
}

/// What `act` logs at `level` and above.
fn logged(level: tracing::Level, act: impl FnOnce()) -> String {
    let log = VecWriter::new();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log.clone())
        .with_ansi(false)
        .with_max_level(level)
        .finish();
    let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
    act();
    log.snapshot_string()
}

/// The real disk, which keeps the order of its reads and publishes, and fails them while the test says so.
#[derive(Default)]
struct Disk {
    fail_reads: AtomicBool,
    fail_publishes: AtomicBool,
    calls: Mutex<Vec<&'static str>>,
    /// A start or a stop of this session takes place during each read.
    session: Option<Connection>,
}

impl Fs for Disk {
    fn read(&self, dir: &ReadDir, name: &OsStr) -> io::Result<Vec<u8>> {
        self.calls.lock().unwrap().push("read");
        self.session
            .as_ref()
            .map(|session| session.begin(connection::Change::Connecting));
        match self.fail_reads.load(Ordering::SeqCst) {
            true => Err(io::ErrorKind::PermissionDenied.into()),
            false => dir.read_vouched(name),
        }
    }

    fn publish(&self, staged: Staged<'_>) -> io::Result<()> {
        self.calls.lock().unwrap().push("publish");
        match self.fail_publishes.load(Ordering::SeqCst) {
            true => Err(io::ErrorKind::PermissionDenied.into()),
            false => staged.publish(),
        }
    }
}

fn store_on(state_dir: &Path, disk: &Arc<Disk>) -> SettingsStore {
    SettingsStore::over(VersionedFile::with_fs(state_dir, Arc::clone(disk) as _), None)
}

fn bytes(state_dir: &Path) -> Vec<u8> {
    std::fs::read(state_dir.join(STATE_FILE_NAME)).unwrap()
}

fn names_in(state_dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(state_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

// Reading =============================================================================================================

#[skuld::test]
fn a_missing_file_reads_as_the_defaults() {
    let dir = tempfile::tempdir().unwrap();

    assert_eq!(read(dir.path()), (Revision::absent(), SystemSettings::default()));
    assert!(names_in(dir.path()).is_empty(), "a read writes nothing");
}

#[skuld::test]
fn a_file_of_a_newer_release_and_a_corrupt_one_are_unreadable() {
    for content in [r#"{"version":99}"#, "not json", r#"{"version":1,"revision":"r"}"#] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(STATE_FILE_NAME), content).unwrap();

        assert_eq!(*store(dir.path()).settings(), Settings::Unreadable, "{content}");
    }
}

/// Every app asks every few seconds.
#[skuld::test]
fn a_file_that_cannot_be_read_is_warned_of_once() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(STATE_FILE_NAME), "not json").unwrap();
    let bridge = store(dir.path());

    let log = logged(tracing::Level::WARN, || {
        for _ in 0..3 {
            assert_eq!(*bridge.settings(), Settings::Unreadable);
        }
    });

    assert_eq!(log.matches("WARN").count(), 1, "{log}");
}

/// A scanner had the file open, say.
#[skuld::test]
fn a_read_that_fails_is_warned_of_once_and_made_again() {
    let dir = tempfile::tempdir().unwrap();
    apply_change(dir.path(), add_rule("1")).unwrap();
    let disk = Arc::new(Disk::default());
    let bridge = store_on(dir.path(), &disk);

    disk.fail_reads.store(true, Ordering::SeqCst);
    let log = logged(tracing::Level::WARN, || {
        for _ in 0..3 {
            let failed = bridge.settings();
            assert!(matches!(*failed, Settings::ReadFailed { .. }), "{failed:?}");
            assert_eq!(failed.view(), SettingsView::ReadFailed);
            assert_eq!(failed.revision(), SettingsView::ReadFailed.revision());
        }
    });
    disk.fail_reads.store(false, Ordering::SeqCst);

    assert_eq!(log.matches("WARN").count(), 1, "{log}");
    assert_eq!(parts(&bridge.settings()), read(dir.path()));
}

// apply_change ========================================================================================================

#[skuld::test]
fn a_change_survives_a_new_reader() {
    let dir = tempfile::tempdir().unwrap();

    let added = apply_change(dir.path(), SettingsChange::AddServers(vec![server("a")])).unwrap();
    let after_add = read(dir.path());
    let ported = apply_change(dir.path(), SettingsChange::SetLocalPort(port(5000))).unwrap();
    let after_port = read(dir.path());

    let mut expected = SystemSettings {
        servers: vec![server("a")],
        selected_server: Some("a".to_owned()),
        ..SystemSettings::default()
    };
    assert_eq!(after_add.1, expected);
    expected.local_port = port(5000);
    assert_eq!(after_port.1, expected);
    assert!(
        after_add.0 != Revision::absent() && after_add.0 != after_port.0,
        "each write has a revision of its own: {:?}, {:?}",
        after_add.0,
        after_port.0
    );
    assert_eq!(added, SettingsView::of(&after_add.0, &after_add.1, &[]));
    assert_eq!(ported, SettingsView::of(&after_port.0, &after_port.1, &[]));
}

#[skuld::test]
fn a_no_op_keeps_the_revision() {
    let dir = tempfile::tempdir().unwrap();
    let default_port = SettingsChange::SetLocalPort(<SystemSettings>::default().local_port);

    let over_nothing = apply_change(dir.path(), default_port).unwrap();
    assert_eq!(
        over_nothing,
        SettingsView::of(&Revision::absent(), &SystemSettings::default(), &[])
    );
    assert!(
        names_in(dir.path()).is_empty(),
        "nothing changed, so nothing is written"
    );

    let first = apply_change(dir.path(), SettingsChange::SetProxyHttp(true)).unwrap();
    let before = bytes(dir.path());
    let again = apply_change(dir.path(), SettingsChange::SetProxyHttp(true)).unwrap();
    assert_eq!(again, first);
    assert_eq!(bytes(dir.path()), before);
}

#[skuld::test]
fn a_rejected_change_leaves_the_file_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    apply_change(dir.path(), add_rule("1")).unwrap();
    let before = bytes(dir.path());
    let mut bad = server("a");
    bad.plugin = Some("../x".to_owned());

    let refused = apply_change(dir.path(), SettingsChange::AddServers(vec![bad]));

    assert!(
        matches!(refused, Err(ChangeError::Rejected(Rejected::MalformedPluginName))),
        "{refused:?}"
    );
    assert_eq!(bytes(dir.path()), before);
}

/// Each change reads the settings, adds a rule and writes them. One made to a read from before another's write drops that
/// other's rule.
#[skuld::test]
fn changes_made_at_once_all_land() {
    const THREADS: usize = 8;
    const CHANGES: usize = 10;
    let dir = tempfile::tempdir().unwrap();
    let disk = Arc::new(Disk::default());
    let store = store_on(dir.path(), &disk);
    let start = Barrier::new(THREADS);
    let ids = |thread: usize| (0..CHANGES).map(move |change| format!("{thread}-{change}"));

    std::thread::scope(|scope| {
        for thread in 0..THREADS {
            let (store, start) = (&store, &start);
            scope.spawn(move || {
                start.wait();
                for id in ids(thread) {
                    store.apply_change(add_rule(&id)).unwrap();
                }
            });
        }
    });

    // A second read in a change is one that another change can come after. Whether one does is up to the scheduler, so the
    // rules below need not show it.
    assert_eq!(
        *disk.calls.lock().unwrap(),
        ["read", "publish"].repeat(THREADS * CHANGES)
    );
    let (revision, settings) = read(dir.path());
    let mut landed: Vec<_> = settings.filters.iter().map(|rule| rule.id.0.clone()).collect();
    let mut sent: Vec<_> = (0..THREADS).flat_map(ids).collect();
    landed.sort();
    sent.sort();
    assert_eq!(landed, sent);
    assert_eq!(
        parts(&store.settings()),
        (revision, settings),
        "the bridge holds what the file does"
    );
}

/// A file put back by hand, say.
#[skuld::test]
fn a_change_is_made_to_what_the_file_holds_then() {
    let dir = tempfile::tempdir().unwrap();
    let bridge = store(dir.path());
    bridge.apply_change(add_rule("replaced")).unwrap();
    std::fs::remove_file(dir.path().join(STATE_FILE_NAME)).unwrap();
    apply_change(dir.path(), add_rule("found")).unwrap();

    bridge.apply_change(add_rule("added")).unwrap();
    assert_eq!(read(dir.path()).1.filters, [rule("found"), rule("added")]);

    // A change that has nothing to write shows what it found all the same.
    apply_change(dir.path(), SettingsChange::SetProxyHttp(true)).unwrap();
    let view = bridge.apply_change(SettingsChange::SetProxyHttp(true)).unwrap();

    let (revision, settings) = read(dir.path());
    assert_eq!(view.view, SettingsView::of(&revision, &settings, &[]));
    assert_eq!(parts(&bridge.settings()), (revision, settings));
}

#[skuld::test]
fn a_change_that_is_not_stored_is_not_answered_later_either() {
    let dir = tempfile::tempdir().unwrap();
    let disk = Arc::new(Disk::default());
    let bridge = store_on(dir.path(), &disk);
    bridge.apply_change(add_rule("stored")).unwrap();
    let before = read(dir.path());

    disk.fail_publishes.store(true, Ordering::SeqCst);
    let failed = bridge.apply_change(add_rule("lost"));

    assert!(
        matches!(failed, Err(ChangeError::Store(StoreError::Io(_)))),
        "{failed:?}"
    );
    assert_eq!(read(dir.path()), before);
    assert_eq!(parts(&bridge.settings()), before);
}

#[skuld::test]
fn an_unreadable_file_is_backed_up_by_the_next_change() {
    let corrupt = b"{ not json".as_slice();
    // The second change is one the defaults already satisfy: it is stored all the same.
    for change in [add_rule("1"), SettingsChange::SetProxySocks5(true)] {
        let dir = tempfile::tempdir().unwrap();
        apply_change(dir.path(), SettingsChange::SetProxyHttp(true)).unwrap();
        let earlier = read(dir.path()).0;
        std::fs::write(dir.path().join(STATE_FILE_NAME), corrupt).unwrap();
        let mut expected = SystemSettings::default();
        change.clone().apply(&mut expected).unwrap();

        let view = apply_change(dir.path(), change).unwrap();

        let (revision, settings) = read(dir.path());
        assert_eq!(settings, expected, "the change is made to the defaults");
        assert_eq!(view, SettingsView::of(&revision, &settings, &[]));
        assert!(![earlier, Revision::absent(), SettingsView::Unreadable.revision()].contains(&revision));
        let backup = dir.path().join(format!("{STATE_FILE_NAME}.unreadable.bak"));
        assert_eq!(std::fs::read(backup).unwrap(), corrupt);
    }
}

/// The bytes are unknown and may be good, so a change made to the defaults would lose them.
#[skuld::test]
fn a_change_is_refused_and_the_file_kept_when_the_read_fails() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(STATE_FILE_NAME);
    apply_change(dir.path(), SettingsChange::AddServers(vec![server("a")])).unwrap();
    let before = std::fs::read(&file).unwrap();
    let change = || {
        let refused = apply_change(dir.path(), SettingsChange::SetProxyHttp(true));
        assert!(
            matches!(refused, Err(ChangeError::Store(StoreError::ReadFailed { .. }))),
            "{refused:?}"
        );
        let refused = store(dir.path()).record_validation("a", validation(), &lasting_quiet());
        assert!(
            matches!(refused, Err(NotRecorded::Store(StoreError::ReadFailed { .. }))),
            "{refused:?}"
        );
    };

    #[cfg(windows)]
    {
        let held = util::dir::testing::held_without_sharing(&file);
        util::dir::testing::as_unprivileged_thread(change);
        drop(held);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |mode| std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        mode(0);
        util::dir::testing::as_unprivileged(dir.path(), change);
        mode(0o600);
    }

    assert_eq!(std::fs::read(&file).unwrap(), before);
    assert_eq!(names_in(dir.path()), [STATE_FILE_NAME], "no backup");
}

/// Only the bridge writes the file, so what it read before is still right.
#[skuld::test]
fn a_change_whose_read_fails_leaves_the_settings_already_read() {
    let dir = tempfile::tempdir().unwrap();
    let disk = Arc::new(Disk::default());
    let store = store_on(dir.path(), &disk);
    store.apply_change(add_rule("a")).unwrap();
    let before = store.settings();

    disk.fail_reads.store(true, Ordering::SeqCst);
    store.apply_change(add_rule("b")).unwrap_err();
    assert_eq!(parts(&store.settings()), parts(&before));
}

// record_validation ===================================================================================================

#[skuld::test]
fn a_validation_is_kept_with_its_server_and_is_a_new_revision() {
    let dir = tempfile::tempdir().unwrap();
    apply_change(dir.path(), SettingsChange::AddServers(vec![server("a"), server("b")])).unwrap();
    let (before, mut expected) = read(dir.path());

    store(dir.path())
        .record_validation("b", validation(), &lasting_quiet())
        .unwrap();

    let (after, settings) = read(dir.path());
    expected.servers[1].validation = Some(validation());
    assert_eq!(settings, expected);
    assert_ne!(after, before);
}

#[skuld::test]
fn the_same_validation_again_keeps_the_file_and_the_revision() {
    let dir = tempfile::tempdir().unwrap();
    let bridge = store(dir.path());
    bridge
        .apply_change(SettingsChange::AddServers(vec![server("a")]))
        .unwrap();
    bridge.record_validation("a", validation(), &lasting_quiet()).unwrap();
    let before = (bytes(dir.path()), bridge.settings().revision());

    bridge.record_validation("a", validation(), &lasting_quiet()).unwrap();

    assert_eq!((bytes(dir.path()), bridge.settings().revision()), before);
}

#[skuld::test]
fn a_validation_with_no_server_to_keep_it_is_an_error_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let record = |id| store(dir.path()).record_validation(id, validation(), &lasting_quiet());
    let fresh = record("a");
    assert!(matches!(fresh, Err(NotRecorded::NoSuchServer)), "{fresh:?}");
    assert!(names_in(dir.path()).is_empty());

    apply_change(dir.path(), SettingsChange::AddServers(vec![server("a")])).unwrap();
    let before = bytes(dir.path());
    let deleted = record("deleted");
    assert!(matches!(deleted, Err(NotRecorded::NoSuchServer)), "{deleted:?}");
    assert_eq!(bytes(dir.path()), before);

    std::fs::write(dir.path().join(STATE_FILE_NAME), "not json").unwrap();
    let unreadable = record("a");
    assert!(matches!(unreadable, Err(NotRecorded::Unreadable)), "{unreadable:?}");
    assert_eq!(names_in(dir.path()), [STATE_FILE_NAME]);
    assert_eq!(bytes(dir.path()), b"not json");
}

/// The start begins between the end of the test and the store of its result. The connect stores its own.
#[skuld::test]
fn a_validation_that_a_start_overlapped_is_not_kept() {
    let dir = tempfile::tempdir().unwrap();
    apply_change(dir.path(), SettingsChange::AddServers(vec![server("a")])).unwrap();
    let before = bytes(dir.path());
    let session = Connection::default();
    let disk = Arc::new(Disk {
        session: Some(session.clone()),
        ..Disk::default()
    });
    let bridge = store_on(dir.path(), &disk);
    let quiet = session.quiet().now_or_never().unwrap();

    let recorded = bridge.record_validation("a", validation(), &quiet).unwrap();

    assert_eq!(recorded, RecordValidationOutcome::Overlapped);
    assert_eq!(bytes(dir.path()), before);
    bridge.record_connected("a").unwrap();
    assert!(read(dir.path()).1.servers[0].validation.is_some());
}

/// A state folder whose settings are `settings`, made while `unused_records` gave nothing.
fn folder_with_unused(settings: SystemSettings, unused_records: Vec<OldRecord>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let file = SettingsFile {
        revision: Revision::fresh(),
        settings,
        unused_records,
    };
    VersionedFile::new(dir.path())
        .update(&crate::test_support::OWN, |_| (Change::Store(file), ()))
        .unwrap();
    dir
}

fn unused(state_dir: &Path) -> Vec<OldRecord> {
    match &*store(state_dir).settings() {
        Settings::Read { unused_records, .. } => unused_records.clone(),
        unread => panic!("{unread:?}"),
    }
}

/// The person is told of a record for as long as what it held is not set again.
#[skuld::test]
fn an_unused_record_is_named_until_what_it_held_is_set_again() {
    use Loss::{ServerAndStartupChoice, StartupChoice};
    use OldRecord::{Startup, Target};
    let dir = folder_with_unused(SystemSettings::default(), vec![Target, Startup(ServerAndStartupChoice)]);
    let same_choice = SettingsChange::SetOnStartup(StartupBehavior::default());
    let steps = [
        (
            "another change",
            add_rule("1"),
            vec![Target, Startup(ServerAndStartupChoice)],
        ),
        (
            "a server",
            SettingsChange::AddServers(vec![server("a")]),
            vec![Startup(StartupChoice)],
        ),
        (
            "the list is emptied",
            SettingsChange::DeleteServer { id: "a".to_owned() },
            vec![Startup(StartupChoice)],
        ),
        ("the choice that is there", same_choice.clone(), vec![]),
        ("the same again", same_choice, vec![]),
    ];
    for (step, change, left) in steps {
        let before = read(dir.path()).0;

        let view = apply_change(dir.path(), change).unwrap();

        let (revision, settings) = read(dir.path());
        assert_eq!(view, SettingsView::of(&revision, &settings, &left), "{step}");
        assert_eq!(unused(dir.path()), left, "{step}: in the file");
        assert_eq!(revision == before, step == "the same again", "{step}");
    }
}

/// A connect that reaches the server says nothing of the startup choice.
#[skuld::test]
fn a_test_result_keeps_the_unused_records() {
    let settings = SystemSettings {
        servers: vec![server("a")],
        ..SystemSettings::default()
    };
    let dir = folder_with_unused(settings, vec![OldRecord::Startup(Loss::StartupChoice)]);

    store(dir.path()).record_connected("a").unwrap();

    assert!(read(dir.path()).1.servers[0].validation.is_some());
    assert_eq!(unused(dir.path()), [OldRecord::Startup(Loss::StartupChoice)]);
}

// Secrets =============================================================================================================

#[skuld::test]
fn the_file_shape_dumps_no_secret() {
    let file = SettingsFile {
        revision: Revision::absent(),
        settings: SystemSettings {
            servers: vec![server("a")],
            ..SystemSettings::default()
        },
        unused_records: Vec::new(),
    };

    let dumped = dump::dump!(&file).to_string();

    assert!(!dumped.contains(SECRET_ADDR) && !dumped.contains(SECRET_PW), "{dumped}");
    assert!(dumped.contains("server a"), "the rest is still there: {dumped}");
}

/// The file holds passwords, as the target file does, and is no more open than it.
#[skuld::test]
fn the_settings_file_is_as_closed_as_the_target_file() {
    #[cfg(windows)]
    fn access(path: &Path) -> String {
        crate::test_support::dacl::dacl_sddl(path)
    }
    #[cfg(unix)]
    fn access(path: &Path) -> String {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path).unwrap();
        format!("{:o} {} {}", meta.mode(), meta.uid(), meta.gid())
    }
    let root = tempfile::tempdir().unwrap();
    let (ours, theirs) = (root.path().join("settings"), root.path().join("target"));

    apply_change(&ours, SettingsChange::AddServers(vec![server("a")])).unwrap();
    crate::test_support::target_records::save(&theirs, &crate::target::Target::Off, None).unwrap();

    assert_eq!(access(&ours), access(&theirs), "the folder");
    assert_eq!(
        access(&ours.join(STATE_FILE_NAME)),
        access(&theirs.join(crate::target::STATE_FILE_NAME)),
        "the file"
    );
}
