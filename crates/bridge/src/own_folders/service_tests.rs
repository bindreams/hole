use std::fs;

use tempfile::TempDir;
use util::dir::testing::plant_link;

use super::super::own_folders_tests::{access_of, let_others_in, names};
use super::*;
#[cfg(target_os = "windows")]
use crate::test_support::skuld_fixtures::TUN;

const LOCK: &str = LOCK_FILE_NAME;
const SETTINGS: &str = "bridge-settings.json";
const TARGET: &str = crate::target::STATE_FILE_NAME;
const CRASH_RECORD: &str = "bridge-routes.json";

/// The folders of an installed service, in a temporary one.
struct Service {
    tmp: TempDir,
    root: PathBuf,
    state: PathBuf,
    logs: PathBuf,
}

impl Service {
    /// No folder is there yet.
    fn new() -> Service {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("hole");
        Service {
            state: root.join("state"),
            logs: root.join("logs"),
            root,
            tmp,
        }
    }

    /// All are there, others may change what is in the state folder, and it holds records of a bridge.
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
        self.outer().root_repaired()?.repair_state(&self.state, Busy::Refuse)
    }

    fn outer(&self) -> OuterFolders {
        self.settle(true)
    }

    fn settle(&self, chown: bool) -> OuterFolders {
        OuterFolders::settle(Some(&self.root), Some(&self.logs), chown, MadeFor::ThisAccount)
    }

    /// What `Status` says after a start of the service.
    fn start(&self) -> FolderRepair {
        let repaired = self.outer().root_repaired().unwrap();
        let (told, _lock) = repaired.repair_and_lock(&self.state).unwrap();
        told
    }

    fn path_of(&self, kind: FolderKind) -> &Path {
        match kind {
            FolderKind::ServiceRoot => &self.root,
            FolderKind::ServiceLogs => &self.logs,
            FolderKind::ServiceState => &self.state,
            FolderKind::State | FolderKind::Logs => panic!("not a folder of the service"),
        }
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
            Repair::Closed(kind, _) => panic!("{kind:?} was closed and not repaired"),
        })
        .collect()
}

#[skuld::test]
fn missing_folders_are_made_right_and_nothing_is_reported() {
    let service = Service::new();
    assert_eq!(service.repair().unwrap(), []);
    assert!(service.state.is_dir() && service.logs.is_dir());
    service.assert_right();
    assert_eq!(service.start(), FolderRepair::None);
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
    for kind in [
        FolderKind::ServiceRoot,
        FolderKind::ServiceLogs,
        FolderKind::ServiceState,
    ] {
        let service = Service::new();
        let elsewhere = service.tmp.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join(SETTINGS), "theirs").unwrap();
        let before = access_of(&elsewhere);
        let link = service.path_of(kind);
        if kind != FolderKind::ServiceRoot {
            settle_outer(&service.root, FolderKind::ServiceRoot, true, MadeFor::ThisAccount).unwrap();
        }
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

    let error = settle_state(&service.state, false, Busy::Wait, MadeFor::ThisAccount).unwrap_err();

    let text = error.to_string();
    assert!(text.contains("left as they are") && !text.contains("chown"), "{text}");
    assert_eq!((access_of(&service.state), names(&service.state)), before);

    let_others_in(&service.root);
    let before = access_of(&service.root);
    settle_outer(&service.root, FolderKind::ServiceRoot, false, MadeFor::ThisAccount).unwrap_err();
    assert_eq!(access_of(&service.root), before);

    let link = service.tmp.path().join("link");
    plant_link(&service.root, &link);
    settle_state(&link, false, Busy::Wait, MadeFor::ThisAccount).unwrap_err();
    settle_outer(&link, FolderKind::ServiceRoot, false, MadeFor::ThisAccount).unwrap_err();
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
    let start = std::thread::spawn(move || settle_state(&state, true, Busy::Wait, MadeFor::ThisAccount));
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
            std::thread::spawn(move || settle_state(&state, true, Busy::Wait, MadeFor::ThisAccount))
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

fn outer(root: Result<Vec<Repair>, RepairError>, logs: Result<Vec<Repair>, RepairError>) -> OuterFolders {
    OuterFolders {
        chown: true,
        made_for: MadeFor::ThisAccount,
        root,
        logs,
    }
}

fn failed(folder: FolderKind) -> Result<Vec<Repair>, RepairError> {
    Err(RepairError {
        folder,
        reason: not_taken(Path::new("folder"), io::Error::other("no")),
        repairs: vec![Repair::LinkRemoved(folder)],
    })
}

#[skuld::test]
fn no_log_is_opened_in_a_folder_that_could_not_be_repaired() {
    let root = service_state_dir().parent().unwrap().to_path_buf();
    let elsewhere = tempfile::tempdir().unwrap();
    let why = |folders: &OuterFolders, dir: &Path| folders.why_not_log_in(dir).map(|e| e.folder);

    let broken_root = outer(failed(FolderKind::ServiceRoot), Ok(vec![]));
    assert_eq!(why(&broken_root, &root.join("other")), Some(FolderKind::ServiceRoot));
    assert_eq!(why(&broken_root, elsewhere.path()), None);
    let broken_logs = outer(Ok(vec![]), failed(FolderKind::ServiceLogs));
    assert_eq!(why(&broken_logs, &service_log_dir()), Some(FolderKind::ServiceLogs));
    assert_eq!(why(&broken_logs, elsewhere.path()), None);
    assert_eq!(why(&outer(Ok(vec![]), Ok(vec![])), &service_log_dir()), None);
}

#[skuld::test]
fn a_log_folder_that_cannot_be_repaired_does_not_keep_the_service_from_starting() {
    let service = Service::new();
    settle_outer(&service.root, FolderKind::ServiceRoot, true, MadeFor::ThisAccount).unwrap();
    fs::write(&service.logs, "file").unwrap();

    assert_eq!(service.start(), FolderRepair::None);

    assert_eq!(fs::read_to_string(&service.logs).unwrap(), "file");
}

#[skuld::test]
fn a_repaired_log_folder_keeps_its_logs() {
    let service = Service::new();
    service.repair().unwrap();
    let log = service.logs.join("bridge.log");
    fs::write(&log, "old").unwrap();
    let_others_in(&service.logs);

    assert_eq!(kinds(&service.repair().unwrap()), [(FolderKind::ServiceLogs, false)]);

    assert_eq!(fs::read_to_string(&log).unwrap(), "old");
    service.assert_right();
}

#[skuld::test]
fn a_command_without_elevation_repairs_and_logs_nothing_in_the_services_folders() {
    let service = Service::with_wrong_state();
    let before = access_of(&service.state);
    for treatment in [Treatment::RepairUnlessInUse, Treatment::Repair, Treatment::MakeMissing] {
        let folders = OuterFolders::of_a_command(treatment, false);

        assert!(folders.why_not_log_in(&service_log_dir()).is_some());
        folders.repair_state(&service.state).unwrap_err();
    }

    assert_eq!(access_of(&service.state), before);
}

#[skuld::test]
fn a_start_has_the_lock_after_the_repair_and_tells_of_every_folder() {
    let service = Service::with_wrong_state();
    let first = outer(Ok(vec![Repair::LinkRemoved(FolderKind::ServiceRoot)]), Ok(vec![]))
        .root_repaired()
        .unwrap();

    let (told, _lock) = first.repair_and_lock(&service.state).unwrap();

    assert_eq!(told, FolderRepair::LinkRemoved);
    assert!(BridgeLiveness::try_acquire(&service.state, None).unwrap().is_none());
}

impl Service {
    /// Everything a command could change of the three folders and of what is in them.
    fn snapshot(&self) -> Vec<(PathBuf, String, Vec<u8>)> {
        let mut found = Vec::new();
        let mut folders = vec![self.root.clone()];
        while let Some(folder) = folders.pop() {
            found.push((folder.clone(), access_of(&folder), Vec::new()));
            for name in names(&folder) {
                let path = folder.join(name);
                match fs::symlink_metadata(&path).unwrap().is_dir() {
                    true => folders.push(path),
                    false => found.push((path.clone(), access_of(&path), fs::read(&path).unwrap())),
                }
            }
        }
        found
    }
}

/// What a command does that only logs in the service's folders, and what the service makes of it.
#[skuld::test]
fn a_command_that_only_makes_missing_folders_leaves_a_wrong_one_as_it_is_and_the_service_repairs_and_tells() {
    // (the wrong folder, the folder no log is opened in)
    let table = [
        (FolderKind::ServiceRoot, Some(FolderKind::ServiceRoot)),
        (FolderKind::ServiceLogs, Some(FolderKind::ServiceLogs)),
        (FolderKind::ServiceState, None),
    ];
    for (wrong, no_log_in) in table {
        let service = Service::new();
        service.repair().unwrap();
        for (folder, name) in [(&service.state, SETTINGS), (&service.logs, "bridge.log")] {
            fs::write(folder.join(name), name).unwrap();
        }
        let_others_in(service.path_of(wrong));
        let before = service.snapshot();

        let outer = service.settle(false);

        assert_eq!(service.snapshot(), before, "{wrong:?}");
        assert_eq!(outer.why_not_log_in(&service_log_dir()).map(|e| e.folder), no_log_in);
        assert_eq!(service.start(), FolderRepair::Permissions, "{wrong:?}");
        // The next start has nothing to tell.
        assert_eq!(service.start(), FolderRepair::None, "{wrong:?}");
    }
}

#[skuld::test]
fn a_link_is_left_by_a_command_that_only_makes_missing_folders_and_the_service_removes_and_tells() {
    let service = Service::new();
    let elsewhere = service.tmp.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    plant_link(&elsewhere, &service.root);

    let outer = service.settle(false);

    assert!(outer.why_not_log_in(&service_log_dir()).is_some());
    assert!(fs::read_link(&service.root).is_ok());
    assert!(names(&elsewhere).is_empty());
    assert_eq!(service.start(), FolderRepair::LinkRemoved);
}

#[skuld::test]
fn folders_a_command_makes_are_right_for_the_service() {
    let service = Service::new();

    let outer = service.settle(false);

    assert!(outer.why_not_log_in(&service_log_dir()).is_none());
    assert!(service.root.is_dir() && service.logs.is_dir() && !service.state.exists());
    assert_eq!(service.start(), FolderRepair::None);
}

#[skuld::test]
fn an_unlock_changes_nothing_while_a_bridge_runs_and_repairs_when_none_does() {
    let service = Service::with_wrong_state();
    let_others_in(&service.root);
    let_others_in(&service.logs);
    let folder = Dir::open_to_take(&service.state).unwrap();
    let running = BridgeLiveness::try_acquire_in(&folder).unwrap().unwrap();
    // Windows lets nobody read a locked file, so what is in it is not compared.
    let look = || {
        let folders = [&service.root, &service.logs, &service.state];
        folders.map(|folder| (access_of(folder), names(folder)))
    };
    let before = look();

    let outer = OuterFolders::unless_a_bridge_runs(&service.state, || service.outer());

    assert!(outer.why_not_log_in(&service_log_dir()).is_some());
    let error = outer.repair_state(&service.state).unwrap_err();
    assert!(error.is_in_use() && error.repairs.is_empty(), "{error:?}");
    assert_eq!(look(), before);

    drop((running, folder));
    let outer = OuterFolders::unless_a_bridge_runs(&service.state, || {
        let start = BridgeLiveness::try_acquire(&service.state, None).unwrap();
        assert!(start.is_none(), "a bridge can start during the repair");
        service.outer()
    });
    assert_eq!(outer.repair_state(&service.state).unwrap().len(), 3);
    service.assert_right();
}

/// What a link leads to is no folder of the service's: a lock held there is no bridge, and nothing is made there.
#[skuld::test]
fn an_unlock_repairs_a_link_in_place_of_the_outer_folder_whatever_is_locked_behind_it() {
    for held in [true, false] {
        let service = Service::new();
        let target = service.tmp.path().join("elsewhere");
        fs::create_dir_all(target.join("state")).unwrap();
        plant_link(&target, &service.root);
        let folder = Dir::open_to_take(&target.join("state")).unwrap();
        let _lock = held.then(|| BridgeLiveness::try_acquire_in(&folder).unwrap().unwrap());
        fs::write(target.join("state").join("bridge-failclosed.json"), "").unwrap();
        let before = names(&target.join("state"));

        // As a release does when the link cannot be removed.
        let unrepaired = lock_unrepaired(&service.state).expect("a lock behind the link counts as a bridge");
        assert!(unrepaired.lock.is_none(), "held: {held}");
        assert_eq!(unrepaired.names_a_block, cfg!(target_os = "macos"));

        let outer = OuterFolders::unless_a_bridge_runs(&service.state, || service.outer());

        let repairs = outer.repair_state(&service.state).unwrap();
        assert_eq!(kinds(&repairs), [(FolderKind::ServiceRoot, true)], "held: {held}");
        assert_eq!(names(&target.join("state")), before, "held: {held}");
        service.assert_right();
    }
}

#[skuld::test]
fn a_folder_is_one_of_the_services_however_its_path_is_spelled() {
    let service = Service::new();
    service.repair().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let link = elsewhere.path().join("link");
    plant_link(&service.root, &link);
    let in_it = [
        service.logs.clone(),
        service.logs.join("not there"),
        service.root.join("..").join("hole").join("logs"),
        link.join("logs"),
    ];
    for dir in in_it {
        assert!(is_in(&dir, &service.logs), "{dir:?}");
    }
    #[cfg(target_os = "windows")]
    assert!(is_in(
        Path::new(&service.logs.to_str().unwrap().to_uppercase()),
        &service.logs
    ));
    for dir in [&service.root, &service.state, &elsewhere.path().to_path_buf()] {
        assert!(!is_in(dir, &service.logs), "{dir:?}");
    }
}

/// A command that logs there would make it.
#[skuld::test]
fn a_folder_that_is_not_there_yet_is_one_of_the_services_however_its_path_is_spelled() {
    let parent = tempfile::tempdir().unwrap();
    let logs = parent.path().join("hole").join("logs");
    let through = parent.path().join("link");
    fs::create_dir(parent.path().join("real")).unwrap();
    plant_link(&parent.path().join("real"), &through);

    assert!(is_in(&parent.path().join("Hole").join("LOGS").join("below"), &logs));
    assert!(is_in(
        &through.join("hole").join("logs"),
        &parent.path().join("real").join("hole").join("logs")
    ));
    for other in ["hole", "other/logs", "logs", "hole/other"] {
        assert!(!is_in(&parent.path().join(other), &logs), "{other}");
    }
}

/// On the elevated lane (the `TUN` label): only an elevated process can make a folder SYSTEM's.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN], serial = TUN)]
fn a_folder_a_command_makes_has_no_entry_for_the_person_and_the_service_does_not_repair_it() {
    let service = Service::new();
    let (root, logs) = (Some(service.root.as_path()), Some(service.logs.as_path()));

    let outer = OuterFolders::settle(root, logs, false, MadeFor::TheService);

    outer.root_repaired().unwrap();
    for kind in [FolderKind::ServiceRoot, FolderKind::ServiceLogs] {
        let folder = Dir::open_to_take(service.path_of(kind)).unwrap();
        assert!(platform::is_right_for_the_service(&folder, kind).unwrap(), "{kind:?}");
    }
}

/// On the elevated lane (the `TUN` label): only an elevated process can give a folder to SYSTEM.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN], serial = TUN)]
fn a_state_folder_a_command_repaired_is_the_services_unless_a_bridge_runs_in_it() {
    use crate::test_support::dacl::printed_sddl;
    let entries = |sddl: &str| sddl[sddl.find('(').unwrap()..].to_owned();
    let of_the_service = entries(&printed_sddl("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
    let service = Service::with_wrong_state();

    service.outer().repair_state(&service.state).unwrap();
    assert_eq!(entries(&access_of(&service.state)), of_the_service);

    let me = util::account::current_user_sid().unwrap();
    super::super::own_folders_tests::set_list(
        &service.state,
        &format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me})"),
    );
    let before = access_of(&service.state);
    let running = BridgeLiveness::try_acquire(&service.state, None).unwrap().unwrap();
    service.outer().repair_state(&service.state).unwrap();
    assert_eq!(access_of(&service.state), before);
    drop(running);
    service.outer().repair_state(&service.state).unwrap();
    assert_eq!(entries(&access_of(&service.state)), of_the_service);
}

#[skuld::test]
fn an_error_tells_the_repairs_made_before_it() {
    let service = Service::with_wrong_state();
    let_others_in(&service.root);
    let_others_in(&service.logs);
    let folder = Dir::open_to_take(&service.state).unwrap();
    let _running = BridgeLiveness::try_acquire_in(&folder).unwrap().unwrap();

    let error = service.repair().unwrap_err();

    assert!(error.is_in_use());
    assert_eq!(
        kinds(&error.repairs),
        [(FolderKind::ServiceRoot, false), (FolderKind::ServiceLogs, false)]
    );
    // In one folder: a link was removed, and then no folder could be made.
    let link = || Repair::LinkRemoved(FolderKind::ServiceState);
    let failed_after = with_privileges(FolderKind::ServiceState, || Err(Reason::InUse(service.state.clone())));
    assert_eq!(with_repairs(failed_after, vec![link()]).unwrap_err().repairs, [link()]);
    let both = outer(failed(FolderKind::ServiceRoot), failed(FolderKind::ServiceLogs));
    assert_eq!(both.root_repaired().unwrap_err().repairs.len(), 2);
}

/// What `f` logs.
fn log_of<R>(f: impl FnOnce() -> R) -> (String, R) {
    let log = crate::test_support::log_capture::VecWriter::new();
    let _guard = garter::tracing_test::set_default_in_current_thread(
        tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .finish(),
    );
    let done = f();
    (log.snapshot_string(), done)
}

/// A file that cannot be moved ends the take in the closed folder, which the next start does not find open to others.
#[cfg(target_os = "windows")]
#[skuld::test]
fn a_repair_that_is_cut_off_says_that_others_could_change_the_folder() {
    let service = Service::with_wrong_state();
    let pinned = super::super::own_folders_tests::pin(&service.state.join(CRASH_RECORD));

    let (log, repaired) = log_of(|| service.repair());
    drop(pinned);

    let error = repaired.unwrap_err();
    assert!(
        matches!(&error.reason, Reason::NotTaken { path, .. } if path.ends_with(CRASH_RECORD)),
        "{error:?}"
    );
    assert!(log.contains("could change the service's state folder"), "{log}");
    let told = told(&error.repairs).join("\n");
    assert!(told.contains("could change the service's state folder"), "{told}");
    assert!(told.contains("servers and the filter rules"), "{told}");
}

#[skuld::test]
fn a_repair_is_logged_when_it_is_made_and_says_that_others_could_change_the_folder() {
    let service = Service::with_wrong_state();

    let (log, repairs) = log_of(|| service.repair().unwrap());

    let summary = repairs[0].summary();
    assert!(log.contains(&summary), "{log}");
    assert!(summary.contains("could change the service's state folder"), "{summary}");
}

#[skuld::test]
fn a_start_that_cannot_open_the_lock_file_names_it() {
    let service = Service::new();
    service.repair().unwrap();
    fs::create_dir(service.state.join(LOCK)).unwrap();
    let start = outer(Ok(vec![]), Ok(vec![])).root_repaired().unwrap();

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

/// Lets others read `path`, and only that.
fn let_others_read(path: &Path) {
    #[cfg(target_os = "windows")]
    {
        let me = util::account::current_user_sid().unwrap();
        let list = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{me})(A;OICI;0x1200a9;;;BU)");
        super::super::own_folders_tests::set_list(path, &list);
    }
    #[cfg(target_os = "macos")]
    super::super::own_folders_tests::chmod(path, 0o755);
}

#[skuld::test]
fn a_folder_others_could_only_read_is_closed_and_status_says_nothing() {
    let service = Service::new();
    service.repair().unwrap();
    let_others_read(&service.state);

    let repairs = service.repair().unwrap();

    assert_eq!(kinds(&repairs), [(FolderKind::ServiceState, false)]);
    assert_eq!(to_report(&repairs), FolderRepair::None);
    service.assert_right();
}

/// A lookup of a name can wait for a domain controller.
#[skuld::test]
fn no_account_is_looked_up_by_name_for_the_services_folders() {
    let service = Service::with_wrong_state();

    let repairs = service.repair().unwrap();

    let [Repair::Taken(_, taken)] = &repairs[..] else {
        panic!("{repairs:?}");
    };
    let expected = match cfg!(windows) {
        true => "change for S-1-5-11",
        false => " rwxrwxr-x",
    };
    assert!(taken.was.contains(expected), "{}", taken.was);
    assert!(
        !taken.was.contains("root") && !taken.was.contains("wheel"),
        "{}",
        taken.was
    );
}

/// `SetKernelObjectSecurity` and the calls beside it fail with an `HRESULT`.
#[cfg(target_os = "windows")]
#[skuld::test]
fn the_code_of_a_failed_call_is_the_win32_code_wherever_it_is_kept() {
    use ::windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
    let failed = || io::Error::from(::windows::core::Error::from(ERROR_ACCESS_DENIED.to_hresult()));
    let path = Path::new("folder");
    let table = [
        ("a step", not_taken(path, failed())),
        ("a look", unreadable(path, failed())),
        ("privileges", Reason::Privileges(failed())),
        ("an open", refused(path, Cause::Unreadable(failed().into()))),
        ("a new folder", refused(path, Cause::NotMade(failed().into()))),
    ];
    for (what, reason) in table {
        let error = RepairError {
            folder: FolderKind::ServiceRoot,
            reason,
            repairs: vec![],
        };
        assert_eq!(error.os_error(), Some(5), "{what}");
    }
    let busy = io::Error::from(::windows::core::Error::from(ERROR_SHARING_VIOLATION.to_hresult()));
    let error = RepairError {
        folder: FolderKind::ServiceState,
        reason: not_taken(path, busy),
        repairs: vec![],
    };
    assert!(error.to_string().contains("Another program has it open"), "{error}");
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
    for name in names(&service.state) {
        set_flags(&service.state.join(name), 0);
    }

    assert_eq!(
        kinds(&repaired.unwrap()),
        [(FolderKind::ServiceRoot, false), (FolderKind::ServiceState, false)]
    );
    assert!(!service.state.join(CRASH_RECORD).exists());
    service.assert_right();
}

/// A file with a second name may be somebody's elsewhere: it is moved away, and stays as it is.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_frozen_file_with_a_second_name_does_not_stop_a_repair_and_stays_frozen() {
    use super::super::own_folders_tests::set_flags;
    use std::os::macos::fs::MetadataExt;
    let service = Service::with_wrong_state();
    let elsewhere = service.tmp.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    let moved = [CRASH_RECORD, LOCK];
    for name in moved {
        let file = service.state.join(name);
        fs::write(&file, name).unwrap();
        fs::hard_link(&file, elsewhere.join(name)).unwrap();
        set_flags(&file, libc::UF_IMMUTABLE);
    }

    let repaired = service.repair();
    let flags = moved.map(|name| fs::metadata(elsewhere.join(name)).unwrap().st_flags());
    for name in moved {
        set_flags(&elsewhere.join(name), 0);
    }

    assert_eq!(kinds(&repaired.unwrap()), [(FolderKind::ServiceState, false)]);
    assert_eq!(flags, [libc::UF_IMMUTABLE; 2]);
    assert!(!service.state.join(CRASH_RECORD).exists());
    assert_eq!(fs::read_to_string(elsewhere.join(LOCK)).unwrap(), LOCK);
    service.assert_right();
}

/// The record is all that leads to the block of an older version.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_block_record_that_is_set_aside_leaves_one_of_holes_own() {
    use tun_engine::routing::failclosed::failclosed_state::{FailClosedState, STATE_FILE_NAME};
    use tun_engine::routing::failclosed::{pf_record, StateFile};
    let is_own = |service: &Service| match pf_record::read::<FailClosedState>(&service.state) {
        StateFile::Present(record) => record.pf_token.is_empty(),
        _ => false,
    };
    let service = Service::with_wrong_state();
    let record = service.state.join(STATE_FILE_NAME);
    fs::write(&record, "anything").unwrap();
    service.repair().unwrap();
    assert!(is_own(&service));

    // A take that was cut off between the two.
    fs::remove_file(&record).unwrap();
    let_others_in(&service.state);
    service.repair().unwrap();
    assert!(is_own(&service));

    let without = Service::with_wrong_state();
    without.repair().unwrap();
    assert!(!without.state.join(STATE_FILE_NAME).exists());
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
