use std::fs;

use tempfile::TempDir;
use util::dir::testing::plant_link;

use super::super::own_folders_tests::{access_of, let_others_in, names};
use super::*;

const LOCK: &str = LOCK_FILE_NAME;
const SETTINGS: &str = "bridge-settings.json";
const TARGET: &str = crate::target::STATE_FILE_NAME;
const CRASH_RECORD: &str = "bridge-routes.json";

/// The folders of an installed service, in a temporary one.
struct Service {
    tmp: TempDir,
    root: PathBuf,
    state: PathBuf,
}

impl Service {
    /// Neither folder is there yet.
    fn new() -> Service {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("hole");
        Service {
            state: root.join("state"),
            root,
            tmp,
        }
    }

    /// Both are there, others may change what is in the state folder, and it holds records of a bridge.
    fn with_wrong_state() -> Service {
        let service = Service::new();
        service.repair().unwrap();
        for name in [SETTINGS, TARGET, CRASH_RECORD, "notes.txt"] {
            fs::write(service.state.join(name), name).unwrap();
        }
        let_others_in(&service.state);
        service
    }

    fn repair(&self) -> Result<Vec<Repair>, RepairError> {
        settle_both(Some(&self.root), &self.state)
    }

    fn assert_right(&self) {
        assert_eq!(self.repair().unwrap(), []);
    }
}

/// The folder of each repair, and whether a link was removed there.
fn kinds(repairs: &[Repair]) -> Vec<(FolderKind, bool)> {
    repairs
        .iter()
        .map(|repair| match repair {
            Repair::LinkRemoved(kind) => (*kind, true),
            Repair::Taken(kind, _) => (*kind, false),
        })
        .collect()
}

#[skuld::test]
fn missing_folders_are_made_right_and_nothing_is_reported() {
    let service = Service::new();
    assert_eq!(service.repair().unwrap(), []);
    assert!(service.state.is_dir());
    service.assert_right();
}

#[skuld::test]
fn a_repaired_state_folder_keeps_the_settings_and_the_target_and_uses_no_crash_record() {
    let service = Service::with_wrong_state();

    let repairs = service.repair().unwrap();

    let [Repair::Taken(FolderKind::ServiceState, taken)] = &repairs[..] else {
        panic!("{repairs:?}");
    };
    for kept in [SETTINGS, TARGET, "notes.txt"] {
        assert_eq!(fs::read_to_string(service.state.join(kept)).unwrap(), kept);
    }
    assert!(!service.state.join(CRASH_RECORD).exists());
    let (record, aside) = &taken.set_aside[0];
    assert_eq!(record, CRASH_RECORD);
    assert_eq!(fs::read_to_string(service.state.join(aside)).unwrap(), CRASH_RECORD);
    assert!([SETTINGS, TARGET]
        .iter()
        .all(|name| taken.files.iter().any(|file| file == name)));
    service.assert_right();
}

#[skuld::test]
fn a_repaired_outer_folder_leaves_what_is_in_it() {
    let service = Service::new();
    service.repair().unwrap();
    fs::write(service.state.join(SETTINGS), "kept").unwrap();
    let_others_in(&service.root);

    assert_eq!(kinds(&service.repair().unwrap()), [(FolderKind::ServiceRoot, false)]);

    assert_eq!(fs::read_to_string(service.state.join(SETTINGS)).unwrap(), "kept");
    service.assert_right();
}

#[skuld::test]
fn a_link_is_removed_and_what_it_led_to_is_left_as_it_is() {
    for kind in [FolderKind::ServiceRoot, FolderKind::ServiceState] {
        let service = Service::new();
        let elsewhere = service.tmp.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join(SETTINGS), "theirs").unwrap();
        let before = access_of(&elsewhere);
        let link = if kind == FolderKind::ServiceRoot {
            &service.root
        } else {
            settle_root(&service.root, true).unwrap();
            &service.state
        };
        plant_link(&elsewhere, link);

        let repairs = service.repair().unwrap();

        assert_eq!(kinds(&repairs), [(kind, true)]);
        assert_eq!(names(&elsewhere), [SETTINGS]);
        assert_eq!(access_of(&elsewhere), before);
        assert!(!service.state.join(SETTINGS).exists());
        service.assert_right();
    }
}

#[skuld::test]
fn without_the_chown_flag_a_wrong_folder_is_refused_and_nothing_changes() {
    let service = Service::with_wrong_state();
    let before = (access_of(&service.state), names(&service.state));

    let error = settle_state(&service.state, false, Busy::Wait).unwrap_err();

    assert!(error.to_string().contains("--no-chown-dirs"), "{error}");
    assert_eq!((access_of(&service.state), names(&service.state)), before);

    let_others_in(&service.root);
    let before = access_of(&service.root);
    settle_root(&service.root, false).unwrap_err();
    assert_eq!(access_of(&service.root), before);

    let link = service.tmp.path().join("link");
    plant_link(&service.root, &link);
    settle_state(&link, false, Busy::Wait).unwrap_err();
    settle_root(&link, false).unwrap_err();
    assert!(fs::read_link(&link).is_ok());
}

#[skuld::test]
fn a_wrong_folder_a_bridge_runs_in_is_left_alone_and_the_start_waits_for_the_bridge() {
    let service = Service::with_wrong_state();
    let folder = Dir::open_to_take(&service.state).unwrap();
    let running = BridgeLiveness::try_acquire_in(&folder).unwrap().unwrap();
    let before = (access_of(&service.state), names(&service.state));

    assert!(service.repair().unwrap_err().is_in_use());
    assert_eq!((access_of(&service.state), names(&service.state)), before);

    let state = service.state.clone();
    let start = std::thread::spawn(move || settle_state(&state, true, Busy::Wait));
    drop(running);
    assert_eq!(
        kinds(&start.join().unwrap().unwrap()),
        [(FolderKind::ServiceState, false)]
    );
    service.assert_right();
}

#[skuld::test]
fn repairs_at_the_same_time_make_one_repair() {
    let service = Service::with_wrong_state();
    let starts: Vec<_> = (0..4)
        .map(|_| {
            let state = service.state.clone();
            std::thread::spawn(move || settle_state(&state, true, Busy::Wait))
        })
        .collect();

    let repairs: Vec<Repair> = starts
        .into_iter()
        .flat_map(|start| start.join().unwrap().unwrap())
        .collect();

    assert_eq!(kinds(&repairs), [(FolderKind::ServiceState, false)]);
    assert_eq!(fs::read_to_string(service.state.join(SETTINGS)).unwrap(), SETTINGS);
    let set_aside = names(&service.state)
        .into_iter()
        .filter(|name| name.contains("set-aside"));
    assert_eq!(set_aside.count(), 1);
    service.assert_right();
}

#[skuld::test]
fn what_is_at_the_lock_files_name_and_is_no_file_is_moved_away() {
    let service = Service::with_wrong_state();
    fs::create_dir(service.state.join(LOCK)).unwrap();

    assert_eq!(service.repair().unwrap().len(), 1);

    assert!(service.state.join(LOCK).is_file());
    service.assert_right();
}

#[skuld::test]
fn a_file_in_the_place_of_a_folder_is_named_without_its_path() {
    let service = Service::new();
    fs::write(&service.root, "file").unwrap();

    let error = service.repair().unwrap_err();

    assert_eq!(error.folder, FolderKind::ServiceRoot);
    let text = error.to_string();
    assert!(text.contains("the service's folder"), "{text}");
    assert!(!text.contains(service.tmp.path().to_str().unwrap()), "{text}");
    assert_eq!(fs::read_to_string(&service.root).unwrap(), "file");
}

fn at_start(root: Result<Vec<Repair>, RepairError>) -> AtStart {
    AtStart { chown: true, root }
}

#[skuld::test]
fn no_log_is_opened_in_a_folder_that_could_not_be_repaired() {
    let root = service_state_dir().parent().unwrap().to_path_buf();
    let elsewhere = tempfile::tempdir().unwrap();

    let broken = at_start(Err(RepairError {
        folder: FolderKind::ServiceRoot,
        reason: not_taken(&root, io::Error::other("no")),
    }));
    assert!(!broken.may_log_in(&root.join("logs")));
    assert!(broken.may_log_in(elsewhere.path()));
    assert!(at_start(Ok(vec![])).may_log_in(&root.join("logs")));
    assert_eq!(broken.root_repaired().err().unwrap().folder, FolderKind::ServiceRoot);
}

#[skuld::test]
fn a_start_takes_the_lock_after_the_repair_and_tells_of_both_folders() {
    let service = Service::with_wrong_state();
    let first = at_start(Ok(vec![Repair::LinkRemoved(FolderKind::ServiceRoot)]))
        .root_repaired()
        .unwrap();

    let (repairs, _lock) = first.repair_and_lock(&service.state).unwrap();

    assert_eq!(
        kinds(&repairs),
        [(FolderKind::ServiceRoot, true), (FolderKind::ServiceState, false)]
    );
    assert!(BridgeLiveness::try_acquire(&service.state, None).unwrap().is_none());
}

#[skuld::test]
fn a_start_that_cannot_open_the_lock_file_names_it() {
    let service = Service::new();
    service.repair().unwrap();
    fs::create_dir(service.state.join(LOCK)).unwrap();
    let start = at_start(Ok(vec![])).root_repaired().unwrap();

    let error = start.repair_and_lock(&service.state).err().unwrap();

    let path = service.state.join(LOCK).display().to_string();
    assert!(!error.to_string().contains(&path));
    assert!(crate::liveness::text_with_lock_file(&*error).contains(&path));
}

#[skuld::test]
fn status_tells_the_repair_that_may_have_lost_the_most() {
    let taken = || {
        let service = Service::with_wrong_state();
        service.repair().unwrap().remove(0)
    };
    let link = || Repair::LinkRemoved(FolderKind::ServiceRoot);
    assert_eq!(to_report(&[]), FolderRepair::None);
    assert_eq!(to_report(&[taken()]), FolderRepair::Permissions);
    assert_eq!(to_report(&[link(), taken()]), FolderRepair::LinkRemoved);
    assert_eq!(to_report(&[taken(), link()]), FolderRepair::LinkRemoved);
}

/// `uchg` stops root too.
#[cfg(target_os = "macos")]
#[skuld::test]
fn flags_that_keep_a_file_from_being_changed_do_not_stop_a_repair() {
    use super::super::own_folders_tests::set_flags;
    let service = Service::with_wrong_state();
    fs::write(service.state.join(LOCK), "").unwrap();
    let_others_in(&service.root);
    let frozen = [SETTINGS, CRASH_RECORD, LOCK, "."].map(|name| service.state.join(name));
    for path in frozen.iter().chain([&service.root]) {
        set_flags(path, libc::UF_IMMUTABLE);
    }

    let repaired = service.repair();
    for path in frozen.iter().chain([&service.root]).filter(|path| path.exists()) {
        set_flags(path, 0);
    }

    assert_eq!(
        kinds(&repaired.unwrap()),
        [(FolderKind::ServiceRoot, false), (FolderKind::ServiceState, false)]
    );
    assert!(!service.state.join(CRASH_RECORD).exists());
    service.assert_right();
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn a_link_that_is_kept_from_being_changed_is_removed() {
    let service = Service::new();
    let elsewhere = service.tmp.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    plant_link(&elsewhere, &service.root);
    super::super::own_folders_tests::set_flags(&service.root, libc::UF_IMMUTABLE);

    assert_eq!(kinds(&service.repair().unwrap()), [(FolderKind::ServiceRoot, true)]);
    service.assert_right();
}

// The lock comes before every change ==================================================================================

/// Something else than a file is at the lock file's name, and a program keeps it from being renamed.
#[cfg(target_os = "windows")]
#[skuld::test]
fn a_state_folder_whose_lock_cannot_be_had_is_not_changed() {
    let service = Service::with_wrong_state();
    fs::create_dir(service.state.join(LOCK)).unwrap();
    let _pinned = super::super::own_folders_tests::pin(&service.state.join(LOCK));
    let before = (access_of(&service.state), names(&service.state));

    service.repair().unwrap_err();

    assert_eq!((access_of(&service.state), names(&service.state)), before);
}

/// Something else than a file is at the lock file's name, and another repair is about to move it.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_state_folder_another_repair_is_in_is_not_changed() {
    let service = Service::with_wrong_state();
    fs::create_dir(service.state.join(LOCK)).unwrap();
    let folder = Dir::open_to_take(&service.state).unwrap();
    let _other = platform::only_take(&folder).unwrap().unwrap();
    let before = (access_of(&service.state), names(&service.state));

    assert!(service.repair().unwrap_err().is_in_use());

    assert_eq!((access_of(&service.state), names(&service.state)), before);
}
