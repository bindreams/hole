use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use garter::test_utils::WaitableWriter;
use garter::tracing_test::set_default_in_current_thread;
use hole_common::layout::{Migrated, StepError};
use tracing::subscriber::DefaultGuard;
use util::versioned_file::StoreError;

use super::*;

const LEGACY_FILE: &str = "config.json";
const OLD_CONFIG: &str = r#"{"theme":"light","elevation_prompt_shown":true}"#;

fn dir() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

fn config(theme: Theme, elevation_prompt_shown: bool) -> UserConfig {
    UserConfig {
        theme,
        elevation_prompt_shown,
    }
}

/// Every file of the folder with its content, but for the lock.
fn contents(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut contents: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap())
        .map(|entry| (entry.file_name().into_string().unwrap(), entry.path()))
        .filter(|(name, _)| name != AccountLayout::LOCK_FILE)
        .map(|(name, path)| (name, std::fs::read(path).unwrap()))
        .collect();
    contents.sort();
    contents
}

fn names(dir: &Path) -> Vec<String> {
    contents(dir).into_iter().map(|(name, _)| name).collect()
}

fn layout(dir: &Path) -> serde_json::Value {
    let stamp = std::fs::read(dir.join(AccountLayout::STAMP_FILE)).unwrap();
    serde_json::from_slice::<serde_json::Value>(&stamp).unwrap()["layout"].clone()
}

/// `f` while no read of `name` succeeds. `None` where that cannot be: root reads every file.
fn with_a_denied_read<R: Send>(dir: &Path, name: &str, f: impl FnOnce() -> R + Send) -> Option<R> {
    let path = dir.join(name);
    #[cfg(windows)]
    {
        let _held = util::dir::testing::held_without_sharing(&path);
        // Backup rights, which an elevated runner has, read through the holder.
        util::dir::testing::as_unprivileged_thread(|| Some(f()))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |mode| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        mode(0o000);
        let result = std::fs::File::open(&path).is_err().then(f);
        mode(0o600);
        result
    }
}

#[skuld::test]
fn a_new_account_gets_defaults() {
    let dir = dir();
    let store = UserStore::open(dir.path());

    assert_eq!(store.load(), UserConfig::default());
    assert_eq!(names(dir.path()), [AccountLayout::STAMP_FILE]);
    assert_eq!(layout(dir.path()), 1);
}

#[skuld::test]
fn a_change_is_there_at_the_next_start() {
    let dir = dir();
    let stored = UserStore::open(dir.path()).update(|config| config.theme = Theme::Light);

    assert_eq!(stored, Ok(config(Theme::Light, false)));
    assert_eq!(UserStore::open(dir.path()).load(), config(Theme::Light, false));
}

#[skuld::test]
fn an_update_keeps_another_writers_field() {
    let dir = dir();
    let (first, second) = (UserStore::open(dir.path()), UserStore::open(dir.path()));

    first.update(|config| config.theme = Theme::Light).unwrap();
    second.update(|config| config.elevation_prompt_shown = true).unwrap();

    assert_eq!(first.load(), config(Theme::Light, true));
}

#[skuld::test]
fn settings_that_are_not_json_are_replaced_by_the_next_change() {
    let dir = dir();
    let store = UserStore::open(dir.path());
    std::fs::write(dir.path().join(UserConfig::FILE_NAME), "not json").unwrap();
    assert_eq!(store.load(), UserConfig::default());

    store.update(|config| config.theme = Theme::Light).unwrap();

    assert_eq!(store.load(), config(Theme::Light, false));
}

#[skuld::test]
fn settings_of_a_newer_release_are_left_alone() {
    let dir = dir();
    let store = UserStore::open(dir.path());
    std::fs::write(
        dir.path().join(UserConfig::FILE_NAME),
        r#"{"version":2,"theme":"sepia"}"#,
    )
    .unwrap();
    let before = contents(dir.path());

    assert_eq!(
        store.update(|config| config.theme = Theme::Light),
        Err(NotSaved::OfANewerRelease)
    );

    assert_eq!(contents(dir.path()), before);
}

#[skuld::test]
fn settings_that_cannot_be_read_are_left_alone() {
    let dir = dir();
    let store = UserStore::open(dir.path());
    store.update(|config| config.theme = Theme::Light).unwrap();
    let before = contents(dir.path());

    let Some(answer) = with_a_denied_read(dir.path(), UserConfig::FILE_NAME, || {
        store.update(|config| config.elevation_prompt_shown = true)
    }) else {
        return;
    };

    let message = answer.unwrap_err().message();
    assert!(message.contains(UserConfig::FILE_NAME), "{message}");
    assert_eq!(contents(dir.path()), before);
    store.update(|config| config.elevation_prompt_shown = true).unwrap();
    assert_eq!(store.load(), config(Theme::Light, true));
}

#[skuld::test]
fn a_folder_at_the_settings_name_is_left_alone() {
    let dir = dir();
    let store = UserStore::open(dir.path());
    let in_the_way = dir.path().join(UserConfig::FILE_NAME);
    std::fs::create_dir(&in_the_way).unwrap();

    let why = store.update(|config| config.theme = Theme::Light).unwrap_err();

    assert_eq!(
        why,
        NotSaved::Failed(FileFailure {
            file: UserConfig::FILE_NAME,
            problem: FileProblem::NotAFile,
            denied: false,
        })
    );
    assert!(in_the_way.is_dir());
}

// A read inside another app's save ====================================================================================

/// Hands each log line that says `ui.json` read as absent to the closure, from inside that read.
struct AtAbsentRead<F>(Arc<F>);

impl<F: Fn()> io::Write for AtAbsentRead<F> {
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        let text = String::from_utf8_lossy(line);
        if text.contains("state file read as absent") && text.contains(UserConfig::FILE_NAME) {
            (self.0)();
        }
        Ok(line.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Runs `then` each time this thread reads `ui.json` as absent.
fn on_an_absent_read(then: impl Fn() + Send + Sync + 'static) -> DefaultGuard {
    let then = Arc::new(then);
    set_default_in_current_thread(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(move || AtAbsentRead(Arc::clone(&then)))
            .finish(),
    )
}

/// On Windows a read inside another app's replace answers `Absent` for a file that exists. The other app holds the
/// folder's lock while it saves.
#[skuld::test]
fn settings_read_as_absent_inside_another_apps_save_are_not_taken_for_the_defaults() {
    let dir = dir();
    let store = UserStore::open(dir.path());
    let other_app = Mutex::new(Some(FolderLock::<AccountLayout>::acquire(dir.path(), None).unwrap()));
    let path = dir.path().join(UserConfig::FILE_NAME);
    let _log = on_an_absent_read(move || {
        if let Some(lock) = other_app.lock().unwrap().take() {
            std::fs::write(&path, r#"{"version":1,"theme":"light","elevation_prompt_shown":true}"#).unwrap();
            drop(lock);
        }
    });

    assert_eq!(store.load(), config(Theme::Light, true));
}

#[skuld::test]
fn the_defaults_are_taken_only_from_a_read_under_the_folders_lock() {
    let dir = dir();
    let store = UserStore::open(dir.path());
    let locked_at_each_read = Arc::new(Mutex::new(Vec::new()));
    let _log = on_an_absent_read({
        let locked_at_each_read = Arc::clone(&locked_at_each_read);
        let dir = dir.path().to_owned();
        move || {
            let other = FolderLock::<AccountLayout>::try_acquire(&dir, None).unwrap();
            locked_at_each_read.lock().unwrap().push(other.is_none());
        }
    });

    assert_eq!(store.load(), UserConfig::default());

    assert_eq!(locked_at_each_read.lock().unwrap().last(), Some(&true));
}

#[skuld::test]
fn a_folder_that_cannot_be_locked_gives_the_defaults_and_says_so_in_the_log() {
    let dir = dir();
    let store = UserStore::open(dir.path());
    let lock = dir.path().join(AccountLayout::LOCK_FILE);
    std::fs::remove_file(&lock).unwrap();
    std::fs::create_dir(&lock).unwrap();
    let writer = WaitableWriter::new();
    let _log = set_default_in_current_thread(
        tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_ansi(false)
            .finish(),
    );

    assert_eq!(store.load(), UserConfig::default());

    let log = writer.snapshot();
    assert!(log.contains("could not be locked"), "{log}");
}

// An update that did not finish =======================================================================================

/// The old file cannot be read: the person sees the default theme, is told which file is why nothing is saved, and has
/// the old theme once the file can be read.
#[skuld::test]
fn an_update_below_the_layout_stores_nothing() {
    let dir = dir();
    std::fs::write(dir.path().join(LEGACY_FILE), OLD_CONFIG).unwrap();
    let before = contents(dir.path());

    let Some(store) = with_a_denied_read(dir.path(), LEGACY_FILE, || UserStore::open(dir.path())) else {
        return;
    };

    assert_eq!(store.load(), UserConfig::default());
    let message = store
        .update(|config| config.theme = Theme::Light)
        .unwrap_err()
        .message();
    assert!(message.contains(LEGACY_FILE), "{message}");
    assert_eq!(contents(dir.path()), before);
    assert_eq!(UserStore::open(dir.path()).load(), config(Theme::Light, true));
}

#[skuld::test]
fn a_folder_whose_lock_cannot_be_taken_is_left_alone() {
    let dir = dir();
    std::fs::write(dir.path().join(LEGACY_FILE), OLD_CONFIG).unwrap();
    std::fs::create_dir(dir.path().join(AccountLayout::LOCK_FILE)).unwrap();
    let before = contents(dir.path());

    let store = UserStore::open(dir.path());

    let message = store
        .update(|config| config.theme = Theme::Light)
        .unwrap_err()
        .message();
    assert!(message.contains(AccountLayout::LOCK_FILE), "{message}");
    assert_eq!(contents(dir.path()), before);
}

// Two apps at once ====================================================================================================

#[skuld::test]
fn an_update_holds_the_folders_lock_while_it_decides() {
    let dir = dir();
    let store = UserStore::open(dir.path());

    store
        .update(|_| {
            let other = FolderLock::<AccountLayout>::try_acquire(dir.path(), None).unwrap();
            assert!(other.is_none(), "another app could store at the same time");
        })
        .unwrap();
}

#[skuld::test]
fn an_update_waits_for_the_other_app_and_keeps_its_change() {
    let dir = dir();
    let dir = dir.path();
    let store = UserStore::open(dir);
    let released = Arc::new(AtomicBool::new(false));
    let lock = FolderLock::<AccountLayout>::acquire(dir, None).unwrap();

    std::thread::scope(|threads| {
        let waiting = threads.spawn(|| {
            store.update(|config| {
                assert!(released.load(Ordering::SeqCst), "it did not wait");
                config.elevation_prompt_shown = true;
            })
        });
        VersionedFile::<UserConfig>::new(dir)
            .update(&AccountPlacement, |_| (Change::Store(config(Theme::Light, false)), ()))
            .unwrap();
        released.store(true, Ordering::SeqCst);
        drop(lock);
        waiting.join().unwrap().unwrap();
    });

    assert_eq!(store.load(), config(Theme::Light, true));
}

#[skuld::test]
fn a_second_app_waits_for_the_first_ones_update() {
    let dir = dir();
    let dir = dir.path();
    std::fs::write(dir.join(LEGACY_FILE), OLD_CONFIG).unwrap();
    let lock = FolderLock::<AccountLayout>::acquire(dir, None).unwrap();

    let second = std::thread::scope(|threads| {
        let second = threads.spawn(|| UserStore::open(dir));
        let migrated = migrate(&lock, &AccountPlacement);
        assert!(
            matches!(migrated, Migrated::Advanced { from: 0, to: 1, .. }),
            "{migrated:?}"
        );
        drop(lock);
        second.join().unwrap()
    });

    assert_eq!(second.unfinished, None);
    assert_eq!(second.load(), config(Theme::Light, true));
}

// Whose the folder is =================================================================================================

#[cfg(unix)]
#[skuld::test]
fn only_the_account_can_look_into_the_folder() {
    use std::os::unix::fs::PermissionsExt;
    let parent = dir();
    let dir = parent.path().join("hole");
    let store = UserStore::open(&dir);
    store.update(|config| config.theme = Theme::Light).unwrap();

    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join(UserConfig::FILE_NAME)), 0o600);
}

#[skuld::test]
fn the_foreign_folder_dialog_has_a_command_that_can_be_pasted() {
    let message = foreign_folder_dialog_message(Path::new("/Users/bob/Library/Application Support/hole"));
    assert!(
        message.ends_with(r#"sudo chown -R "$(id -un)" '/Users/bob/Library/Application Support/hole'"#),
        "{message}"
    );
}

// What a person is told ===============================================================================================

fn move_out(file: &str) -> String {
    format!(
        "Hole could not save this. Your account may not open or replace {file} in Hole's settings folder. Move the file \
         out of the folder, then quit Hole and open it again."
    )
}

fn unfinished_text(cause: &str) -> String {
    format!(
        "Hole could not finish updating its settings: {cause}. Quit Hole and open it again. If this stays, see \
         Troubleshooting."
    )
}

#[skuld::test]
fn an_unfinished_update_names_the_file_and_what_to_do() {
    let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
    let other = || io::Error::other("the disk is broken");
    let lock = |error| lock_not_taken(&error);
    let unfinished = |migrated: Migrated| failure_of(migrated.report().unfinished.unwrap());
    let stamp = |error| {
        unfinished(Migrated::StampUnreadable {
            stamp: AccountLayout::STAMP_FILE,
            error: Arc::new(error),
        })
    };
    let stopped = |error| {
        unfinished(Migrated::Stopped {
            reached: 0,
            error,
            unused: Vec::new(),
        })
    };
    let read = |error| StepError::Read {
        file: LEGACY_FILE,
        error: Arc::new(error),
    };
    let write = |error| StepError::Write {
        file: UserConfig::FILE_NAME,
        error: StoreError::Io(error),
    };
    let not_a_file = StepError::NotAFile {
        file: UserConfig::FILE_NAME,
    };
    let table = [
        (lock(denied()), move_out("settings.lock")),
        (lock(other()), unfinished_text("settings.lock could not be read")),
        (stamp(denied()), move_out("layout.json")),
        (stamp(other()), unfinished_text("layout.json could not be read")),
        (stopped(read(denied())), move_out("config.json")),
        (stopped(read(other())), unfinished_text("config.json could not be read")),
        (stopped(write(denied())), move_out("ui.json")),
        (stopped(write(other())), unfinished_text("ui.json could not be saved")),
        (stopped(not_a_file), unfinished_text("ui.json is not a file")),
    ];
    for (why, text) in table {
        assert_eq!(NotSaved::UpdateUnfinished(why).message(), text);
    }
}

// A name somebody planted =============================================================================================

/// The row "the account's own settings" of the bridge's `dir_writers_tests` says the same. What is not a plain file of
/// its own is never written through: it is replaced where the store could read it, and else left with an error.
#[skuld::test]
fn a_change_never_writes_through_a_planted_name() {
    use util::dir::testing::{plant, runner_is_the_system, PlantedName};
    let kinds = [
        (PlantedName::HardLink, !runner_is_the_system()),
        (PlantedName::SymlinkToFile, false),
        #[cfg(unix)]
        (PlantedName::Fifo, false),
    ];
    for (kind, replaced) in kinds {
        let (elsewhere, dir) = (dir(), dir());
        let victim = elsewhere.path().join(UserConfig::FILE_NAME);
        let other = UserStore::open(elsewhere.path());
        other.update(|config| config.theme = Theme::Light).unwrap();
        let before = std::fs::read(&victim).unwrap();
        let store = UserStore::open(dir.path());
        let name = dir.path().join(UserConfig::FILE_NAME);
        plant(kind, &victim, &name);

        let changed = store.update(|config| config.elevation_prompt_shown = true);

        assert_eq!(std::fs::read(&victim).unwrap(), before, "{kind:?}");
        let planted = std::fs::symlink_metadata(&name).unwrap();
        if replaced {
            assert_eq!(changed, Ok(config(Theme::Light, true)), "{kind:?}");
            assert!(planted.is_file(), "{kind:?}");
            assert_ne!(std::fs::read(&name).unwrap(), before, "{kind:?}");
        } else {
            assert!(matches!(changed, Err(NotSaved::Failed(_))), "{kind:?}: {changed:?}");
            let still = matches!(kind, PlantedName::HardLink) || !planted.is_file();
            assert!(still, "{kind:?}: what was planted is gone");
        }
    }
}
