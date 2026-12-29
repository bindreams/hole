use std::sync::Arc;

use hole_common::config::{FilterAction, FilterRule, MatchType, StartupBehavior};
use hole_common::settings::{RuleId, SettingsChange, SystemSettings};

use super::*;
use crate::session_config::session_config;
use crate::settings::{self, Settings, SettingsStore};
use crate::target::{self, Target};
use crate::test_support::old_records::{self, STARTUP_FILE, TARGET_FILE};

const STAMP_FILE: &str = StateLayout::STAMP_FILE;

fn open(dir: &Path) -> StateFolder {
    StateFolder::open(dir, None).unwrap()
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

/// [`StateFolder::open`] while no read of `name` succeeds. `None` where that cannot be: root reads every file.
fn open_with_a_denied_read(dir: &Path, name: &str) -> Option<StateFolder> {
    let path = dir.join(name);
    #[cfg(windows)]
    {
        let _held = util::dir::testing::held_without_sharing(&path);
        // Backup rights, which an elevated runner has, read through the holder.
        util::dir::testing::as_unprivileged_thread(|| Some(open(dir)))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |mode| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        mode(0o000);
        let folder = std::fs::File::open(&path).is_err().then(|| open(dir));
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
    target::apply(dir, None, |_| Target::Off).unwrap();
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
    assert!(StateFolder::try_open(dir.path(), None).unwrap().is_none());
    drop(bridge);

    let folder = StateFolder::try_open(dir.path(), None).unwrap().expect("a free folder");

    assert_eq!(folder.unfinished_update(), None);
    assert!(BridgeLiveness::try_acquire(dir.path(), None).unwrap().is_none());
}
