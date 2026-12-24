use super::*;
use hole_common::config::{FilterAction, FilterRule, MatchType, ServerEntry};
use hole_common::protocol::ServerTestOutcome;
use hole_common::settings::{RuleId, StoredRule};
use std::num::NonZeroU16;
use std::sync::mpsc;
use util::versioned_file::Change;

use crate::state_placement::TargetPlacement;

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

fn read(state_dir: &Path) -> (Revision, SystemSettings) {
    match load(state_dir) {
        Settings::Read { revision, settings } => (revision, settings),
        Settings::Unreadable => panic!("the settings cannot be read"),
    }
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

        assert_eq!(load(dir.path()), Settings::Unreadable, "{content}");
    }
}

// apply_change ========================================================================================================

#[skuld::test]
fn a_change_survives_a_new_reader() {
    let dir = tempfile::tempdir().unwrap();

    let added = apply_change(dir.path(), None, SettingsChange::AddServers(vec![server("a")])).unwrap();
    let after_add = read(dir.path());
    let ported = apply_change(dir.path(), None, SettingsChange::SetLocalPort(port(5000))).unwrap();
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
    assert_eq!(added, SettingsView::of(&after_add.0, &after_add.1));
    assert_eq!(ported, SettingsView::of(&after_port.0, &after_port.1));
}

#[skuld::test]
fn a_no_op_keeps_the_revision() {
    let dir = tempfile::tempdir().unwrap();
    let default_port = SettingsChange::SetLocalPort(SystemSettings::default().local_port);

    let over_nothing = apply_change(dir.path(), None, default_port).unwrap();
    assert_eq!(
        over_nothing,
        SettingsView::of(&Revision::absent(), &SystemSettings::default())
    );
    assert!(
        names_in(dir.path()).is_empty(),
        "nothing changed, so nothing is written"
    );

    let first = apply_change(dir.path(), None, SettingsChange::SetProxyHttp(true)).unwrap();
    let before = bytes(dir.path());
    let again = apply_change(dir.path(), None, SettingsChange::SetProxyHttp(true)).unwrap();
    assert_eq!(again, first);
    assert_eq!(bytes(dir.path()), before);
}

#[skuld::test]
fn a_rejected_change_leaves_the_file_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    apply_change(dir.path(), None, add_rule("1")).unwrap();
    let before = bytes(dir.path());
    let mut bad = server("a");
    bad.plugin = Some("../x".to_owned());

    let refused = apply_change(dir.path(), None, SettingsChange::AddServers(vec![bad]));

    assert!(
        matches!(refused, Err(ChangeError::Rejected(Rejected::MalformedPluginName))),
        "{refused:?}"
    );
    assert_eq!(bytes(dir.path()), before);
}

/// The other writer holds the file between its read and its write. The change made meanwhile waits for it, and keeps
/// what it wrote.
#[skuld::test]
fn two_changes_to_different_fields_both_land() {
    let dir = tempfile::tempdir().unwrap();
    let (entered_tx, entered) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let other = std::thread::spawn({
        let dir = dir.path().to_owned();
        move || {
            settings_file(&dir)
                .update(&TargetPlacement { owner: None }, |_| {
                    entered_tx.send(()).unwrap();
                    released.recv().unwrap();
                    let mut settings = SystemSettings::default();
                    SettingsChange::SetProxyHttp(true).apply(&mut settings).unwrap();
                    let revision = Revision::fresh();
                    (Change::Store(SettingsFile { revision, settings }), ())
                })
                .unwrap();
        }
    });
    entered.recv().unwrap();
    let (started_tx, started) = mpsc::channel();
    let this = std::thread::spawn({
        let dir = dir.path().to_owned();
        move || {
            started_tx.send(()).unwrap();
            apply_change(&dir, None, SettingsChange::SetLocalPort(port(5000))).unwrap();
        }
    });
    started.recv().unwrap();
    release.send(()).unwrap();
    other.join().unwrap();
    this.join().unwrap();

    let (_, settings) = read(dir.path());
    assert_eq!((settings.proxy_http, settings.local_port), (true, port(5000)));
}

#[skuld::test]
fn an_unreadable_file_is_backed_up_by_the_next_change() {
    let corrupt = b"{ not json".as_slice();
    // The second change is one the defaults already satisfy: it is stored all the same.
    for change in [add_rule("1"), SettingsChange::SetProxySocks5(true)] {
        let dir = tempfile::tempdir().unwrap();
        apply_change(dir.path(), None, SettingsChange::SetProxyHttp(true)).unwrap();
        let earlier = read(dir.path()).0;
        std::fs::write(dir.path().join(STATE_FILE_NAME), corrupt).unwrap();
        let mut expected = SystemSettings::default();
        change.clone().apply(&mut expected).unwrap();

        let view = apply_change(dir.path(), None, change).unwrap();

        let (revision, settings) = read(dir.path());
        assert_eq!(settings, expected, "the change is made to the defaults");
        assert_eq!(view, SettingsView::of(&revision, &settings));
        assert!(![earlier, Revision::absent(), Revision::unreadable()].contains(&revision));
        let backup = dir.path().join(format!("{STATE_FILE_NAME}.unreadable.bak"));
        assert_eq!(std::fs::read(backup).unwrap(), corrupt);
    }
}

/// The bytes are unknown and may be good, so a change made to the defaults would lose them.
#[skuld::test]
fn a_change_is_refused_and_the_file_kept_when_the_read_fails() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(STATE_FILE_NAME);
    apply_change(dir.path(), None, SettingsChange::AddServers(vec![server("a")])).unwrap();
    let before = std::fs::read(&file).unwrap();
    let change = || {
        let refused = apply_change(dir.path(), None, SettingsChange::SetProxyHttp(true));
        assert!(
            matches!(refused, Err(ChangeError::Store(StoreError::ReadFailed { .. }))),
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

// record_validation ===================================================================================================

#[skuld::test]
fn a_validation_is_kept_with_its_server_and_is_a_new_revision() {
    let dir = tempfile::tempdir().unwrap();
    apply_change(
        dir.path(),
        None,
        SettingsChange::AddServers(vec![server("a"), server("b")]),
    )
    .unwrap();
    let (before, mut expected) = read(dir.path());

    record_validation(dir.path(), None, "b", validation()).unwrap();

    let (after, settings) = read(dir.path());
    expected.servers[1].validation = Some(validation());
    assert_eq!(settings, expected);
    assert_ne!(after, before);
}

#[skuld::test]
fn a_validation_with_no_server_to_keep_it_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    record_validation(dir.path(), None, "a", validation()).unwrap();
    assert!(names_in(dir.path()).is_empty());

    apply_change(dir.path(), None, SettingsChange::AddServers(vec![server("a")])).unwrap();
    let before = bytes(dir.path());
    record_validation(dir.path(), None, "deleted", validation()).unwrap();
    assert_eq!(bytes(dir.path()), before);

    std::fs::write(dir.path().join(STATE_FILE_NAME), "not json").unwrap();
    record_validation(dir.path(), None, "a", validation()).unwrap();
    assert_eq!(names_in(dir.path()), [STATE_FILE_NAME]);
    assert_eq!(bytes(dir.path()), b"not json");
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

    apply_change(&ours, None, SettingsChange::AddServers(vec![server("a")])).unwrap();
    crate::test_support::target_records::save(&theirs, &crate::target::Target::Off, None).unwrap();

    assert_eq!(access(&ours), access(&theirs), "the folder");
    assert_eq!(
        access(&ours.join(STATE_FILE_NAME)),
        access(&theirs.join(crate::target::STATE_FILE_NAME)),
        "the file"
    );
}
