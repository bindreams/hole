use std::path::Path;
use std::sync::Arc;

use hole_common::config::{FilterAction, FilterRule, MatchType, StartupBehavior};
use hole_common::layout::FolderLayout;
use hole_common::protocol::FileProblem;
use hole_common::settings::{RuleId, SettingsChange, SystemSettings};

use super::*;
use crate::liveness::BridgeLiveness;
use crate::session_config::session_config;
use crate::settings::{self, Settings, SettingsStore};
use crate::state_layout::StateLayout;
use crate::target::{self, Target};
use crate::test_support::log_capture::VecWriter;
use crate::test_support::old_records::{self, STARTUP_FILE, TARGET_FILE};
use crate::test_support::state_lock;

const STAMP_FILE: &str = StateLayout::STAMP_FILE;

fn open(dir: &Path) -> StateFolder {
    StateFolder::open(state_lock(dir), None)
}

fn unfinished(file: &str, problem: FileProblem) -> Option<UnfinishedUpdate> {
    Some(UnfinishedUpdate {
        file: file.into(),
        problem,
    })
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn loaded(dir: &Path) -> Arc<Settings> {
    SettingsStore::new(dir, None).settings()
}

fn settings(dir: &Path) -> SystemSettings {
    match &*loaded(dir) {
        Settings::Read { settings, .. } => settings.clone(),
        unread => panic!("{unread:?}"),
    }
}

/// [`open`] while no read of `name` succeeds. `None` where that cannot be: root reads every file.
fn open_with_a_denied_read(dir: &Path, name: &str) -> Option<StateFolder> {
    let path = dir.join(name);
    let lock = state_lock(dir);
    let open = || StateFolder::open(lock, None);
    #[cfg(windows)]
    {
        let _held = util::dir::testing::held_without_sharing(&path);
        // Backup rights, which an elevated runner has, read through the holder.
        util::dir::testing::as_unprivileged_thread(|| Some(open()))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |mode| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        mode(0o000);
        let folder = std::fs::File::open(&path).is_err().then(open);
        mode(0o600);
        folder
    }
}

/// The person who updates connected is connected again as before: the same server, port, rules and DNS.
#[skuld::test]
fn an_update_from_0_7_keeps_the_tunnel_and_its_server() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    old_records::write_connected(dir, "home", "older");
    let startup = std::fs::read(dir.join(STARTUP_FILE)).unwrap();

    let folder = open(dir);

    assert_eq!(folder.unfinished_update(), None);
    let Target::Connected { source } = target::load(dir) else {
        panic!("{:?}", target::load(dir));
    };
    assert_eq!(session_config(&source, &loaded(dir)), Ok(old_records::session("home")));
    assert_eq!(std::fs::read(dir.join(STARTUP_FILE)).unwrap(), startup);
}

/// 0.6 kept no record of a connection.
#[skuld::test]
fn an_update_from_0_6_starts_from_defaults() {
    let dir = tempfile::tempdir().unwrap();

    let folder = open(dir.path());

    assert_eq!(folder.unfinished_update(), None);
    assert_eq!(settings(dir.path()), SystemSettings::default());
    assert_eq!(
        names(dir.path()),
        [STAMP_FILE, StateLayout::LOCK_FILE, settings::STATE_FILE_NAME]
    );
}

/// Each record that is there and cannot be used is named in the log once, also where the other one gave a server.
#[skuld::test]
fn a_seed_names_the_records_it_could_not_use() {
    let good_target = || Some(old_records::target(Some(old_records::config("home"))));
    let good_startup = || {
        Some(old_records::startup(
            "do_not_connect",
            Some(old_records::config("home")),
        ))
    };
    let bad = || Some("not json".to_owned());
    let later = |record: &str| Some(format!(r#"{{ "version": 2, {record} }}"#));
    let this_release = later(r#""target": { "state": "off" }"#);
    let rows = [
        ("no records", None, None, vec![], vec![]),
        ("both good", good_target(), good_startup(), vec![], vec![]),
        (
            "both bad",
            bad(),
            bad(),
            vec![TARGET_FILE, STARTUP_FILE],
            vec![TARGET_FILE, STARTUP_FILE],
        ),
        (
            "a bad target, a server",
            bad(),
            good_startup(),
            vec![TARGET_FILE],
            vec![],
        ),
        ("a bad target alone", bad(), None, vec![TARGET_FILE], vec![TARGET_FILE]),
        (
            "a bad startup choice, a server",
            good_target(),
            bad(),
            vec![STARTUP_FILE],
            vec![STARTUP_FILE],
        ),
        (
            "a startup choice of a later release",
            None,
            later(r#""on_startup": 1"#),
            vec![STARTUP_FILE],
            vec![STARTUP_FILE],
        ),
        ("a target of this release", this_release, None, vec![], vec![]),
    ];
    for (name, target, startup, logged, shown) in rows {
        let dir = tempfile::tempdir().unwrap();
        for (file, text) in [(TARGET_FILE, &target), (STARTUP_FILE, &startup)] {
            if let Some(text) = text {
                std::fs::write(dir.path().join(file), text).unwrap();
            }
        }
        let log = VecWriter::new();
        let guard = garter::tracing_test::set_default_in_current_thread(
            tracing_subscriber::fmt()
                .with_writer(log.clone())
                .with_ansi(false)
                .finish(),
        );
        let folder = open(dir.path());
        drop(guard);

        assert_eq!(folder.unfinished_update(), None, "{name}");
        let log = log.snapshot_string();
        let named: Vec<_> = [TARGET_FILE, STARTUP_FILE]
            .into_iter()
            .filter(|file| {
                let lines = log
                    .lines()
                    .filter(|line| line.contains("could not use this file") && line.contains(file));
                lines.count() == 1
            })
            .collect();
        assert_eq!(named, logged, "{name}: {log}");
        let Settings::Read { unused_records, .. } = &*loaded(dir.path()) else {
            panic!("{name}");
        };
        let told: Vec<_> = unused_records.iter().map(|record| record.file_name()).collect();
        assert_eq!(told, shown, "{name}");
    }
}

fn change(dir: &Path, change: SettingsChange) {
    SettingsStore::new(dir, None).apply_change(change).unwrap();
}

/// The old records are still there, and say something else than the settings do by now.
#[skuld::test]
fn a_seed_cut_off_before_its_stamp_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    old_records::write_connected(dir, "home", "older");
    drop(open(dir));
    change(dir, SettingsChange::SetOnStartup(StartupBehavior::AlwaysConnect));
    std::fs::remove_file(dir.join(STAMP_FILE)).unwrap();
    let kept = std::fs::read(dir.join(settings::STATE_FILE_NAME)).unwrap();

    let folder = open(dir);

    assert_eq!(folder.unfinished_update(), None);
    assert_eq!(std::fs::read(dir.join(settings::STATE_FILE_NAME)).unwrap(), kept);
    assert!(dir.join(STAMP_FILE).is_file());
}

#[skuld::test]
fn a_restart_does_not_reseed() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    old_records::write_connected(dir, "home", "older");
    drop(open(dir));
    assert_eq!(settings(dir).servers.len(), 1);
    change(dir, SettingsChange::DeleteServer { id: "home".into() });

    let _folder = open(dir);

    assert_eq!(settings(dir).servers, []);
}

/// The server of a record that cannot be read now is not lost: the next start that can read it brings it over.
#[skuld::test]
fn a_seed_that_cannot_read_a_record_creates_nothing() {
    for denied in [TARGET_FILE, STARTUP_FILE] {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        old_records::write_connected(dir, "home", "older");

        let Some(folder) = open_with_a_denied_read(dir, denied) else {
            continue;
        };

        assert_eq!(folder.unfinished_update(), unfinished(denied, FileProblem::NotRead));
        assert_eq!(names(dir), [StateLayout::LOCK_FILE, STARTUP_FILE, TARGET_FILE]);
        drop(folder);
        assert_eq!(open(dir).unfinished_update(), None);
        assert_eq!(
            settings(dir),
            old_records::settings("home", StartupBehavior::RestoreLastState)
        );
    }
}

#[skuld::test]
fn a_layout_that_cannot_be_read_leaves_the_update_unfinished() {
    let dir = tempfile::tempdir().unwrap();
    drop(open(dir.path()));

    let Some(folder) = open_with_a_denied_read(dir.path(), STAMP_FILE) else {
        return;
    };

    assert_eq!(folder.unfinished_update(), unfinished(STAMP_FILE, FileProblem::NotRead));
}

#[skuld::test]
fn a_folder_at_the_settings_name_leaves_the_update_unfinished() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(settings::STATE_FILE_NAME)).unwrap();

    let folder = open(dir.path());

    assert_eq!(
        folder.unfinished_update(),
        unfinished(settings::STATE_FILE_NAME, FileProblem::NotAFile)
    );
}

/// The settings are there, so the next seed has nothing to take the server from, and need not.
#[skuld::test]
fn off_after_a_seed_whose_stamp_failed_stays_off() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    old_records::write_connected(dir, "home", "older");
    std::fs::create_dir(dir.join(STAMP_FILE)).unwrap();
    let folder = open(dir);
    assert_eq!(
        folder.unfinished_update(),
        unfinished(STAMP_FILE, FileProblem::NotStored)
    );
    target::apply(dir, &crate::test_support::OWN, |_| Target::Off).unwrap();
    drop(folder);
    std::fs::remove_dir(dir.join(STAMP_FILE)).unwrap();

    let folder = open(dir);

    assert_eq!(folder.unfinished_update(), None);
    assert_eq!(target::load(dir), Target::Off);
    assert_eq!(
        settings(dir),
        old_records::settings("home", StartupBehavior::RestoreLastState)
    );
}

/// A store that was cut off leaves the settings file with the name of its backup too. A system file with two names is
/// not read, so without the removal no start would read the settings again.
#[skuld::test]
fn every_start_removes_the_backup_name_a_cut_off_store_left() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    drop(open(dir));
    let rule = FilterRule {
        address: "example.com".into(),
        matching: MatchType::Exactly,
        action: FilterAction::Block,
    };
    change(
        dir,
        SettingsChange::AddRule {
            id: RuleId("r1".into()),
            rule,
        },
    );
    let backup = format!("{}.unreadable.bak", settings::STATE_FILE_NAME);
    std::fs::hard_link(dir.join(settings::STATE_FILE_NAME), dir.join(&backup)).unwrap();

    let folder = open(dir);

    assert_eq!(folder.unfinished_update(), None);
    assert!(!dir.join(&backup).exists());
    assert_eq!(settings(dir).filters.len(), 1);
}

#[skuld::test]
fn one_process_at_a_time_has_the_folder() {
    let dir = tempfile::tempdir().unwrap();
    let bridge = open(dir.path());
    assert!(BridgeLiveness::try_acquire(dir.path(), None).unwrap().is_none());
    drop(bridge);

    let folder = open(dir.path());

    assert_eq!(folder.unfinished_update(), None);
    assert!(BridgeLiveness::try_acquire(dir.path(), None).unwrap().is_none());
}
