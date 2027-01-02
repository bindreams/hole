use std::cell::RefCell;
use std::fs;

use tempfile::TempDir;
use util::dir::testing::plant_link;

#[cfg(target_os = "windows")]
use super::super::own_folders_tests::set_list;
use super::super::own_folders_tests::{access_of, let_others_in, names};
use super::*;
use crate::settings::{Settings, SettingsStore};
use crate::state_folder::StateFolder;
#[cfg(target_os = "windows")]
use crate::test_support::skuld_fixtures::TUN;
use crate::test_support::{old_records, service_account};
#[cfg(target_os = "windows")]
use util::dir::OpenFile;

const LOCK: &str = LOCK_FILE_NAME;
const STAMP: &str = <StateLayout as hole_common::layout::FolderLayout>::STAMP_FILE;
const SETTINGS: &str = "bridge-settings.json";
const TARGET: &str = crate::target::STATE_FILE_NAME;
const CRASH_RECORD: &str = "bridge-routes.json";
const ALL: [ServiceFolder; 3] = [ServiceFolder::Root, ServiceFolder::State, ServiceFolder::Logs];

/// The folders of an installed service, in a temporary one.
pub(crate) struct Service {
    pub(crate) tmp: TempDir,
    pub(crate) own: ServiceFolders,
}

type StartError = Box<dyn std::error::Error + Send + Sync>;

/// What a start of the service did, which has ended.
#[derive(Debug)]
struct Started {
    repairs: Vec<Repair>,
    report: FolderRepair,
}

fn no_bridge_runs(_: &Dir) -> io::Result<()> {
    panic!("no bridge runs in the folder");
}

fn folder_error(e: &StartError) -> &ServiceFolderError {
    e.downcast_ref().unwrap_or_else(|| panic!("{e:?}"))
}

impl Service {
    /// No folder is there yet.
    pub(crate) fn new() -> Service {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("hole");
        let own = ServiceFolders {
            state: root.join("state"),
            logs: root.join("logs"),
            root,
            account: service_account(),
        };
        Service { tmp, own }
    }

    /// The service has started once.
    pub(crate) fn installed() -> Service {
        let service = Service::new();
        service.start();
        service
    }

    /// Others may change what is in the state folder, and it holds records of a bridge.
    fn with_wrong_state() -> Service {
        let service = Service::installed();
        for name in [SETTINGS, TARGET, CRASH_RECORD, "notes.txt"] {
            fs::write(service.own.state.join(name), name).unwrap();
        }
        let_others_in(&service.own.state);
        service
    }

    pub(crate) fn outer(&self, chown: bool) -> OuterFolders {
        OuterFolders::of_a_start(self.own.clone(), &self.own.state, &self.own.logs, chown)
    }

    fn start_with(&self, chown: bool, wait: &dyn Fn(&Dir) -> io::Result<()>) -> Result<Started, StartError> {
        let mut start = self.outer(chown).root_usable()?;
        let _lock = start.repair_and_lock(&self.own.state, wait)?;
        Ok(Started {
            report: start.report(),
            repairs: start.repairs,
        })
    }

    /// The service starts, repairs its folders and brings the state folder to this release's layout.
    pub(crate) fn start_and_open(&self) -> StateFolder {
        let mut start = self.outer(true).root_usable().unwrap();
        let lock = start.repair_and_lock(&self.own.state, &no_bridge_runs).unwrap();
        StateFolder::open(lock, None)
    }

    fn try_start(&self) -> Result<Started, StartError> {
        self.start_with(true, &no_bridge_runs)
    }

    fn start(&self) -> Started {
        self.try_start().unwrap()
    }

    pub(crate) fn path_of(&self, folder: ServiceFolder) -> &Path {
        match folder {
            ServiceFolder::Root => &self.own.root,
            ServiceFolder::State => &self.own.state,
            ServiceFolder::Logs => &self.own.logs,
        }
    }

    fn assert_right(&self) {
        assert_eq!(self.start().repairs, []);
    }

    /// Puts a link in the place of `folder`, and returns the folder it leads to, which holds a file.
    pub(crate) fn plant(&self, folder: ServiceFolder) -> PathBuf {
        let elsewhere = self.tmp.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join(SETTINGS), "theirs").unwrap();
        fs::remove_dir_all(self.path_of(folder)).unwrap();
        plant_link(&elsewhere, self.path_of(folder));
        elsewhere
    }

    /// Everything a command could change of the three folders and of what is in them.
    pub(crate) fn snapshot(&self) -> Vec<(PathBuf, String, Vec<u8>)> {
        let mut found = Vec::new();
        let mut folders = vec![self.own.root.clone()];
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

/// The folder of each repair, and whether a link was removed there.
fn kinds(repairs: &[Repair]) -> Vec<(ServiceFolder, bool)> {
    repairs
        .iter()
        .map(|repair| match &repair.change {
            Change::LinkRemoved => (repair.folder, true),
            Change::Taken(_) => (repair.folder, false),
            Change::CutOff(_) => panic!("{repair:?}"),
        })
        .collect()
}

// A start of the service ==============================================================================================

#[skuld::test]
fn missing_folders_are_made_right_and_nothing_is_reported() {
    for chown in [true, false] {
        let service = Service::new();
        let started = service.start_with(chown, &no_bridge_runs).unwrap();
        assert_eq!((started.repairs, started.report), (vec![], FolderRepair::None));
        assert!(service.own.state.is_dir() && service.own.logs.is_dir());
        service.assert_right();
    }
}

#[skuld::test]
fn each_wrong_folder_is_repaired_once_and_what_is_in_the_outer_ones_stays() {
    for wrong in ALL {
        let service = Service::installed();
        let log = service.own.logs.join("bridge.log");
        for file in [&log, &service.own.state.join(SETTINGS)] {
            fs::write(file, "kept").unwrap();
        }
        let_others_in(service.path_of(wrong));

        let started = service.start();

        assert_eq!(kinds(&started.repairs), [(wrong, false)]);
        assert_eq!(started.report, FolderRepair::Permissions, "{wrong:?}");
        let summary = started.repairs[0].summary();
        assert!(
            summary.contains(&format!("could change {}.", wrong.called())),
            "{summary}"
        );
        for file in [&log, &service.own.state.join(SETTINGS)] {
            assert_eq!(fs::read_to_string(file).unwrap(), "kept", "{wrong:?}");
        }
        // The next start has nothing to tell.
        assert_eq!(service.start().report, FolderRepair::None, "{wrong:?}");
    }
}

#[skuld::test]
fn a_repaired_state_folder_keeps_the_settings_and_the_target_and_uses_no_crash_record() {
    let service = Service::with_wrong_state();

    let repairs = service.start().repairs;

    let [Repair {
        folder: ServiceFolder::State,
        change: Change::Taken(taken),
    }] = &repairs[..]
    else {
        panic!("{repairs:?}");
    };
    for kept in [SETTINGS, TARGET, "notes.txt"] {
        assert_eq!(fs::read_to_string(service.own.state.join(kept)).unwrap(), kept);
    }
    assert!(!service.own.state.join(CRASH_RECORD).exists());
    let (record, aside) = &taken.set_aside[0];
    assert_eq!(record, CRASH_RECORD);
    assert_eq!(fs::read_to_string(service.own.state.join(aside)).unwrap(), CRASH_RECORD);
    assert!([SETTINGS, TARGET]
        .iter()
        .all(|name| taken.files.iter().any(|file| file == name)));
    // A lookup of an account's name can wait for a domain controller.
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

/// The person who updates keeps the tunnel's server, and the new files are as private as in a folder that was right.
#[skuld::test]
fn records_of_an_older_release_in_a_wrong_folder_are_migrated_after_the_repair_and_not_before() {
    let old = || {
        let service = Service::installed();
        old_records::write_connected(&service.own.state, "home", "older");
        service
    };
    let service = old();
    let state = &service.own.state;
    let_others_in(state);
    let before = service.snapshot();

    let refused = service.start_with(false, &no_bridge_runs).unwrap_err();
    assert!(folder_error(&refused).folder == ServiceFolder::State, "{refused:?}");
    assert_eq!(service.snapshot(), before);

    let mut start = service.outer(true).root_usable().unwrap();
    let lock = start.repair_and_lock(state, &no_bridge_runs).unwrap();
    assert_eq!(kinds(&start.repairs), [(ServiceFolder::State, false)]);
    let repaired = names(state);
    assert!(
        ![SETTINGS, STAMP]
            .iter()
            .any(|new| repaired.iter().any(|name| name == new)),
        "{repaired:?}"
    );

    let folder = StateFolder::open(lock, None);

    assert_eq!(folder.unfinished_update(), None);
    let always_right = old();
    drop(always_right.start_and_open());
    let settings = |service: &Service| match &*SettingsStore::new(&service.own.state, None).settings() {
        Settings::Read { settings, .. } => settings.clone(),
        unread => panic!("{unread:?}"),
    };
    assert_eq!(settings(&service), settings(&always_right));
    assert!(settings(&service).servers.iter().any(|server| server.id == "home"));
    assert_eq!(crate::target::load(state), crate::target::load(&always_right.own.state));
    assert_eq!(names(state), names(&always_right.own.state));
    for name in [SETTINGS, STAMP] {
        let access = |service: &Service| access_of(&service.own.state.join(name));
        assert_eq!(access(&service), access(&always_right), "{name}");
    }
}

/// Each file is known by name to the repair, or others keep the access they had to it.
#[skuld::test]
fn a_repair_takes_every_file_a_migration_made() {
    let service = Service::installed();
    let state = &service.own.state;
    old_records::write_connected(state, "home", "older");
    drop(service.start_and_open());
    let_others_in(state);

    let repairs = service.start().repairs;

    let [Repair {
        change: Change::Taken(taken),
        ..
    }] = &repairs[..]
    else {
        panic!("{repairs:?}");
    };
    let mut files = taken.files.clone();
    files.sort();
    assert!(files.iter().any(|name| name == SETTINGS), "{files:?}");
    assert_eq!(files, names(state));
}

#[skuld::test]
fn a_link_is_removed_and_what_it_led_to_is_left_as_it_is() {
    for folder in ALL {
        let service = Service::installed();
        let elsewhere = service.plant(folder);
        let before = access_of(&elsewhere);

        let started = service.start();

        assert_eq!(kinds(&started.repairs), [(folder, true)]);
        assert_eq!(started.report, FolderRepair::LinkRemoved);
        assert_eq!(names(&elsewhere), [SETTINGS]);
        assert_eq!(access_of(&elsewhere), before);
        assert!(!service.own.state.join(SETTINGS).exists());
        service.assert_right();
    }
}

/// Its owner can remove it after the look. Then the next look finds nothing, and the folder is made.
#[skuld::test]
fn a_link_that_is_gone_before_it_is_removed_is_no_failure_and_not_reported() {
    let service = Service::new();
    fs::create_dir(&service.own.root).unwrap();
    let link = service.own.state.clone();
    plant_link(service.tmp.path(), &link);

    assert!(remove_link(None, &link).unwrap());
    assert!(!remove_link(None, &link).unwrap());
}

/// A program that opened the outer folder before can move it, and put another at its name, until the lock is held.
#[skuld::test]
fn a_start_ends_if_the_state_folders_path_leads_elsewhere_by_the_time_it_has_the_lock() {
    let service = Service::installed();
    let mut start = service.outer(true).root_usable().unwrap();
    fs::rename(&service.own.root, service.tmp.path().join("moved")).unwrap();
    fs::create_dir(&service.own.root).unwrap();

    let ended = start.repair_and_lock(&service.own.state, &no_bridge_runs).map(drop);

    let error = ended.expect_err("the state files would be in another folder");
    assert!(matches!(folder_error(&error).reason, Reason::Replaced(_)), "{error:?}");
    let text = folder_error(&error).text();
    assert_eq!(text, "the service's state folder was replaced while Hole looked at it");
    assert_eq!(names(&service.own.root), [""; 0]);
}

/// [`a_start_ends_if_the_state_folders_path_leads_elsewhere_by_the_time_it_has_the_lock`], with another state folder.
#[skuld::test]
fn a_command_saves_nothing_if_the_state_folders_path_leads_elsewhere_by_the_time_it_has_the_lock() {
    let service = Service::installed();
    let state = open_state(&service.own).unwrap();
    drop(lock_state(&state).unwrap());
    fs::rename(&service.own.state, service.own.root.join("moved")).unwrap();
    fs::create_dir(&service.own.state).unwrap();

    let locked = lock_state(&state).map(drop);

    let Err(StateNotLocked::Folder(error)) = locked else {
        panic!("{locked:?}");
    };
    assert!(matches!(error.reason, Reason::Replaced(_)), "{error:?}");
    assert_eq!(names(&service.own.state), [""; 0]);
}

#[skuld::test]
fn without_the_chown_flag_a_wrong_folder_is_refused_and_nothing_changes() {
    for folder in [ServiceFolder::Root, ServiceFolder::State] {
        for link in [false, true] {
            let service = Service::installed();
            match link {
                true => drop(service.plant(folder)),
                false => let_others_in(service.path_of(folder)),
            }
            let before = (access_of(&service.own.root), names(&service.own.root));

            let error = service.start_with(false, &no_bridge_runs).unwrap_err();

            let error = folder_error(&error);
            assert_eq!(error.folder, folder);
            let text = error.text();
            assert!(text.contains(folder.called()) && !text.contains("chown"), "{text}");
            assert_eq!((access_of(&service.own.root), names(&service.own.root)), before);
            assert_eq!(fs::read_link(service.path_of(folder)).is_ok(), link);
        }
    }
}

/// The folders of another service, which are in no folder of Hole's.
#[skuld::test]
fn only_the_installed_services_outer_folders_are_looked_at() {
    let service = Service::installed();
    let other = Service::new();
    fs::create_dir(&other.own.root).unwrap();
    let_others_in(&other.own.root);
    let before = access_of(&other.own.root);

    let outer = OuterFolders::of_a_start(service.own.clone(), &other.own.state, &other.own.logs, true);
    let mut start = outer.root_usable().unwrap();
    start.repair_and_lock(&other.own.state, &no_bridge_runs).unwrap();

    assert_eq!(access_of(&other.own.root), before);
    assert_eq!(start.report(), FolderRepair::None);
    assert!(other.own.state.is_dir() && !other.own.logs.exists());
}

#[skuld::test]
fn a_start_changes_nothing_in_a_wrong_folder_until_the_bridge_that_runs_in_it_has_ended() {
    let service = Service::with_wrong_state();
    let folder = Dir::open_to_take(&service.own.state).unwrap();
    let running = RefCell::new(Some(BridgeLiveness::try_acquire_in(&folder).unwrap().unwrap()));
    let look = || (access_of(&service.own.state), names(&service.own.state));
    let before = look();
    let wait = |folder: &Dir| {
        let running = running.borrow_mut().take().expect("a wait after the bridge has ended");
        assert_eq!(look(), before);
        drop(running);
        wait_until_free(folder)
    };

    let started = service.start_with(true, &wait).unwrap();

    assert!(running.borrow().is_none(), "the start did not wait");
    assert_eq!(kinds(&started.repairs), [(ServiceFolder::State, false)]);
    service.assert_right();
}

#[skuld::test]
fn a_start_has_the_lock_afterwards() {
    let service = Service::with_wrong_state();
    let mut start = service.outer(true).root_usable().unwrap();

    let _lock = start.repair_and_lock(&service.own.state, &no_bridge_runs).unwrap();

    assert!(try_lock_state(&service.own).unwrap().is_none());
}

#[skuld::test]
fn what_is_at_the_lock_files_name_and_is_no_file_is_moved_away() {
    let service = Service::with_wrong_state();
    fs::remove_file(service.own.state.join(LOCK)).unwrap();
    fs::create_dir(service.own.state.join(LOCK)).unwrap();

    assert_eq!(service.start().repairs.len(), 1);

    assert!(service.own.state.join(LOCK).is_file());
    service.assert_right();
}

#[skuld::test]
fn a_file_in_the_place_of_a_folder_is_named_without_its_path() {
    let service = Service::new();
    fs::write(&service.own.root, "file").unwrap();

    let error = service.try_start().unwrap_err();

    let error = folder_error(&error);
    assert_eq!(error.folder, ServiceFolder::Root);
    let text = error.text();
    assert!(text.contains("the service's folder"), "{text}");
    assert!(!text.contains(service.tmp.path().to_str().unwrap()), "{text}");
    assert_eq!(fs::read_to_string(&service.own.root).unwrap(), "file");
}

#[skuld::test]
fn a_log_folder_that_cannot_be_used_is_reported_and_does_not_keep_the_service_from_starting() {
    for state_is_wrong in [false, true] {
        let service = Service::installed();
        fs::remove_dir(&service.own.logs).unwrap();
        fs::write(&service.own.logs, "file").unwrap();
        if state_is_wrong {
            let_others_in(&service.own.state);
        }
        let mut outer = service.outer(true);

        let why = outer.log_dir(&service.own.logs).err().unwrap();
        assert_eq!(why.folder, ServiceFolder::Logs);
        let why = why.text();
        let (log, ()) = log_of(|| outer.log());
        assert!(log.contains(&why), "{log}");
        let expected = match state_is_wrong {
            true => FolderRepair::Permissions,
            false => FolderRepair::LogFolderUnusable,
        };
        assert_eq!(service.start().report, expected);
        assert_eq!(fs::read_to_string(&service.own.logs).unwrap(), "file");
    }
}

#[skuld::test]
fn of_two_repairs_the_one_that_may_have_lost_more_is_reported() {
    let service = Service::installed();
    service.plant(ServiceFolder::Logs);
    let_others_in(&service.own.state);

    let started = service.start();

    let expected = [(ServiceFolder::Logs, true), (ServiceFolder::State, false)];
    assert_eq!(kinds(&started.repairs), expected);
    assert_eq!(started.report, FolderRepair::LinkRemoved);
}

#[skuld::test]
fn a_start_that_cannot_open_the_lock_file_names_it() {
    let service = Service::installed();
    fs::remove_file(service.own.state.join(LOCK)).unwrap();
    fs::create_dir(service.own.state.join(LOCK)).unwrap();

    let error = service.try_start().unwrap_err();

    let path = service.own.state.join(LOCK).display().to_string();
    assert!(!error.to_string().contains(&path));
    assert!(text_of(&*error).unwrap().contains(&path));
}

/// The system's reason is a source of the error, and its first text does not have it.
#[skuld::test]
fn a_failure_is_logged_with_its_sources_and_with_the_folder_it_is_about() {
    let reason = "the reason";
    let not_bound = crate::socket::NotBound(io::Error::other(reason));
    let not_repaired = ServiceFolderError {
        folder: ServiceFolder::State,
        reason: not_taken(Path::new("/secret"), io::Error::other(reason)),
    };
    let (log, ()) = log_of(|| log_failure("the bridge ended", &not_bound));
    assert!(log.contains("the bridge ended"), "{log}");
    assert!(log.contains(&format!("[{reason}]")), "{log}");

    let (log, ()) = log_of(|| log_failure("the bridge ended", &not_repaired));
    let told = format!("the bridge ended: {}", not_repaired.text());
    assert!(log.contains(&told), "{log}");
    assert!(log.contains("could not be taken"), "{log}");
    assert!(!log.contains("secret"), "{log}");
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
    let service = Service::installed();
    let_others_read(&service.own.state);

    let started = service.start();

    assert_eq!(kinds(&started.repairs), [(ServiceFolder::State, false)]);
    assert_eq!(started.report, FolderRepair::None);
    service.assert_right();
}

/// Gives others the right to add a file, which every folder in `ProgramData` gives.
#[cfg(target_os = "windows")]
fn let_others_add(path: &Path) {
    let me = util::account::current_user_sid().unwrap();
    let list = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{me})(A;OICI;0x1200a9;;;BU)(A;CI;DCLCRPCR;;;BU)");
    super::super::own_folders_tests::set_list(path, &list);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn the_right_to_add_to_an_outer_folder_is_taken_away_and_only_logged() {
    for folder in [ServiceFolder::Root, ServiceFolder::Logs] {
        let service = Service::installed();
        let_others_add(service.path_of(folder));

        let started = service.start();

        assert_eq!(kinds(&started.repairs), [(folder, false)]);
        assert_eq!(started.report, FolderRepair::None);
        service.assert_right();
    }
}

/// The folders an install of Hole 0.7.2 leaves, and the parts of that state.
#[cfg(target_os = "windows")]
#[skuld::test]
fn a_command_logs_in_folders_others_can_only_add_to_and_changes_neither() {
    use ServiceFolder::{Logs, Root};
    // (the folders others may add to, whether there is a log folder)
    let table: [(&[ServiceFolder], bool); 4] = [
        (&[Root], true),
        (&[Logs], true),
        (&[Root, Logs], true),
        (&[Root], false),
    ];
    for (wrong, has_logs) in table {
        let service = Service::installed();
        if !has_logs {
            fs::remove_dir(&service.own.logs).unwrap();
        }
        for &folder in wrong {
            let_others_add(service.path_of(folder));
        }
        let lists = || {
            wrong
                .iter()
                .map(|&folder| access_of(service.path_of(folder)))
                .collect::<Vec<_>>()
        };
        let before = lists();

        let mut outer = OuterFolders::of_a_log(service.own.clone(), &service.own.logs, true).unwrap();
        let log_dir = outer.log_dir(&service.own.logs);

        let Ok(LogDir::Open(logs)) = log_dir else {
            panic!("no log with {wrong:?}: {:?}", log_dir.err());
        };
        let there = Dir::open_to_take(&service.own.logs).unwrap();
        assert_eq!(FileId::of(logs.file()).unwrap(), FileId::of(there.file()).unwrap());
        assert_eq!(lists(), before, "{wrong:?}");
        if wrong.contains(&Root) {
            assert_eq!(open_state(&service.own).err().unwrap().folder, Root);
        }
        let started = service.start();
        let repaired: Vec<_> = wrong.iter().map(|&folder| (folder, false)).collect();
        assert_eq!(kinds(&started.repairs), repaired);
        assert_eq!(started.report, FolderRepair::None);
    }
}

// The log =============================================================================================================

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

#[skuld::test]
fn a_repair_of_an_outer_folder_is_logged_once_the_log_is_open_and_one_of_the_state_folder_when_it_is_made() {
    let service = Service::with_wrong_state();
    let_others_in(&service.own.root);
    let outer = service.outer(true);

    let (log, ()) = log_of(|| outer.log());
    assert!(log.contains("could change the service's folder."), "{log}");

    let mut start = outer.root_usable().unwrap();
    let (log, _lock) = log_of(|| start.repair_and_lock(&service.own.state, &no_bridge_runs).unwrap());
    assert!(log.contains(&start.repairs[1].summary()), "{log}");
}

/// A file that cannot be moved ends the take in the closed folder, which the next start does not find open to others.
#[cfg(target_os = "windows")]
#[skuld::test]
fn a_repair_that_is_cut_off_says_that_others_could_change_the_folder() {
    let service = Service::with_wrong_state();
    let _pinned = super::super::own_folders_tests::pin(&service.own.state.join(CRASH_RECORD));
    let mut start = service.outer(true).root_usable().unwrap();

    let (log, entered) = log_of(|| start.repair_and_lock(&service.own.state, &no_bridge_runs).map(drop));

    let error = entered.unwrap_err();
    let reason = &folder_error(&error).reason;
    assert!(
        matches!(reason, Reason::NotTaken { path, .. } if path.ends_with(CRASH_RECORD)),
        "{error:?}"
    );
    assert!(log.contains("could change the service's state folder"), "{log}");
    assert!(matches!(
        &start.repairs[..],
        [Repair {
            change: Change::CutOff(_),
            ..
        }]
    ));
}

/// Every kind of change, in the words of the log.
#[skuld::test]
fn a_summary_says_what_was_changed_and_names_no_path() {
    let taken = |others_could_change, folder_changed| Taken {
        folder_changed,
        others_could_change,
        lock_file_made: true,
        ..Taken::nothing_yet(
            Path::new("/secret"),
            Mismatch {
                is: "secret".into(),
                should: "secret".into(),
                others_could_change,
                administrators_unlisted: None,
            },
        )
    };
    let made = "\n  Made bridge-liveness.lock in it";
    #[rustfmt::skip]
    let table = [
        (Change::LinkRemoved, "There was a link in the place of the service's state folder. The link was removed, and what it led to was left as it is.", FolderRepair::LinkRemoved),
        (Change::Taken(taken(true, true)), "Other accounts could change the service's state folder. The permissions were repaired.", FolderRepair::Permissions),
        (Change::Taken(taken(false, true)), "The permissions of the service's state folder were not those Hole uses. The permissions were repaired.", FolderRepair::None),
        (Change::Taken(taken(true, false)), "Changed files in the service's state folder.", FolderRepair::None),
        (Change::CutOff(taken(true, true)), "Other accounts could change the service's state folder. It is closed to them now.", FolderRepair::Permissions),
        (Change::CutOff(taken(false, true)), "Other accounts had access to the service's state folder. It is closed to them now.", FolderRepair::None),
        (Change::CutOff(taken(true, false)), "Began to repair the service's state folder. Its permissions are as they were.", FolderRepair::None),
    ];
    for (change, expected, report) in table {
        let made = match change {
            Change::LinkRemoved => "",
            Change::Taken(_) | Change::CutOff(_) => made,
        };
        let repair = Repair {
            folder: ServiceFolder::State,
            change,
        };
        assert_eq!(repair.summary(), format!("{expected}{made}"));
        assert_eq!(repair.to_report(), report, "{expected}");
    }
}

/// `SetKernelObjectSecurity` and the calls beside it fail with an `HRESULT`.
#[cfg(target_os = "windows")]
#[skuld::test]
fn the_code_of_a_failed_call_is_the_win32_code_wherever_it_is_kept() {
    use ::windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
    let failed = || io::Error::from(::windows::core::Error::from(ERROR_ACCESS_DENIED.to_hresult()));
    let path = Path::new("folder");
    let error = |reason| ServiceFolderError {
        folder: ServiceFolder::State,
        reason,
    };
    let table = [
        ("a step", not_taken(path, failed())),
        ("a look", unreadable(path, failed())),
        ("privileges", Reason::Privileges(failed())),
        ("an open", refused_as_unusable(path, Cause::Unreadable(failed().into()))),
        (
            "a new folder",
            refused_as_unusable(path, Cause::NotMade(failed().into())),
        ),
    ];
    for (what, reason) in table {
        assert_eq!(error(reason).os_error(), Some(5), "{what}");
    }
    let busy = io::Error::from(::windows::core::Error::from(ERROR_SHARING_VIOLATION.to_hresult()));
    let text = error(not_taken(path, busy)).text();
    assert!(text.contains("Another program has it open"), "{text}");
}

// The commands ========================================================================================================

/// What a command does that logs in the service's folders, and what the service makes of it.
#[skuld::test]
fn a_command_logs_only_in_a_folder_no_other_account_could_change_and_leaves_a_wrong_one_for_the_service() {
    // (the wrong folder, the folder no log is opened in)
    let table = [
        (ServiceFolder::Root, Some(ServiceFolder::Root)),
        (ServiceFolder::Logs, Some(ServiceFolder::Logs)),
        (ServiceFolder::State, None),
    ];
    for (wrong, no_log_in) in table {
        for link in [false, true] {
            let service = Service::installed();
            match link {
                true => drop(service.plant(wrong)),
                false => let_others_in(service.path_of(wrong)),
            }
            let before = (!link).then(|| service.snapshot());

            let mut outer = OuterFolders::of_a_log(service.own.clone(), &service.own.logs, true).unwrap();

            assert_eq!(before, (!link).then(|| service.snapshot()), "{wrong:?}");
            assert_eq!(fs::read_link(service.path_of(wrong)).is_ok(), link);
            let log_dir = outer.log_dir(&service.own.logs);
            assert!(!matches!(log_dir, Ok(LogDir::Path(_))), "{wrong:?}");
            assert_eq!(log_dir.err().map(|e| e.folder), no_log_in);
            let expected = match link {
                true => FolderRepair::LinkRemoved,
                false => FolderRepair::Permissions,
            };
            assert_eq!(service.start().report, expected, "{wrong:?}");
        }
    }
}

/// The path leads elsewhere by then.
#[skuld::test]
fn the_log_is_opened_in_the_folder_that_was_looked_at() {
    let service = Service::installed();
    let mut outer = OuterFolders::of_a_log(service.own.clone(), &service.own.logs, true).unwrap();
    let moved = service.tmp.path().join("moved");
    fs::rename(&service.own.logs, &moved).unwrap();
    fs::create_dir(&service.own.logs).unwrap();

    let Ok(LogDir::Open(logs)) = outer.log_dir(&service.own.logs) else {
        panic!("not the open folder");
    };

    assert_eq!(
        FileId::of(logs.file()).unwrap(),
        FileId::of(Dir::open_to_take(&moved).unwrap().file()).unwrap()
    );
}

#[skuld::test]
fn a_command_that_logs_elsewhere_or_without_elevation_looks_at_no_folder_and_another_makes_missing_ones() {
    let service = Service::new();
    let elsewhere = service.tmp.path().join("elsewhere");
    assert!(OuterFolders::of_a_log(service.own.clone(), &elsewhere, true).is_none());
    assert!(OuterFolders::of_a_log(service.own.clone(), &service.own.logs, false).is_none());
    assert!(!service.own.root.exists());

    let mut outer = OuterFolders::of_a_log(service.own.clone(), &service.own.logs, true).unwrap();

    assert!(outer.log_dir(&service.own.logs).is_ok());
    assert!(service.own.logs.is_dir() && !service.own.state.exists());
    assert_eq!(service.start().report, FolderRepair::None);
}

#[skuld::test]
fn a_command_that_saves_records_opens_only_a_right_state_folder_and_changes_no_other() {
    for wrong in [ServiceFolder::Root, ServiceFolder::State] {
        let service = Service::installed();
        let_others_in(service.path_of(wrong));
        let before = service.snapshot();

        let error = open_state(&service.own).err().unwrap();

        assert_eq!(error.folder, wrong);
        assert_eq!(service.snapshot(), before);
    }
    let service = Service::new();
    assert!(open_state(&service.own).is_ok());
    service.assert_right();
}

/// What a link leads to is no folder of the service's: a lock held there is no bridge, and nothing is made there.
#[skuld::test]
fn the_lock_is_taken_in_a_wrong_folder_and_not_behind_a_link() {
    let service = Service::installed();
    let_others_in(&service.own.root);
    let_others_in(&service.own.state);
    let lock = try_lock_state(&service.own).unwrap().expect("no bridge runs");
    assert!(try_lock_state(&service.own).unwrap().is_none());
    drop(lock);

    for link in [ServiceFolder::Root, ServiceFolder::State] {
        let service = Service::installed();
        let elsewhere = service.plant(link);
        fs::create_dir(elsewhere.join("state")).unwrap();

        try_lock_state(&service.own).err().unwrap();

        assert_eq!(names(&elsewhere), [SETTINGS, "state"]);
        assert!(names(&elsewhere.join("state")).is_empty());
    }
}

#[skuld::test]
fn a_folder_is_one_of_the_services_however_its_path_is_spelled() {
    let service = Service::new();
    service.start();
    let elsewhere = tempfile::tempdir().unwrap();
    let link = elsewhere.path().join("link");
    plant_link(&service.own.root, &link);
    let in_it = [
        service.own.logs.clone(),
        service.own.logs.join("not there"),
        service.own.root.join("..").join("hole").join("logs"),
        link.join("logs"),
    ];
    for dir in in_it {
        assert!(is_in(&dir, &service.own.logs), "{dir:?}");
    }
    #[cfg(target_os = "windows")]
    assert!(is_in(
        Path::new(&service.own.logs.to_str().unwrap().to_uppercase()),
        &service.own.logs
    ));
    for dir in [&service.own.root, &service.own.state, &elsewhere.path().to_path_buf()] {
        assert!(!is_in(dir, &service.own.logs), "{dir:?}");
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

/// Every account that signed in, so this process is let in by it, and an entry for the person shows as one too many.
#[cfg(target_os = "windows")]
pub(crate) fn another_account() -> ServiceAccount {
    ServiceAccount("S-1-5-11".to_owned())
}

/// The accounts that the list of the folder `state` (`"."`) and of each file in it names.
#[cfg(target_os = "windows")]
pub(crate) fn who_is_let_in(state: &Path) -> Vec<(String, Vec<String>)> {
    let accounts_of = |name: String| {
        let entries = crate::test_support::dacl::aces(&access_of(&state.join(&name)));
        let mut accounts: Vec<String> = entries.into_iter().map(|entry| entry.trustee).collect();
        accounts.sort();
        accounts.dedup();
        (name, accounts)
    };
    let all = std::iter::once(".".to_owned()).chain(names(state));
    all.map(accounts_of).collect()
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn a_start_takes_the_persons_entry_off_the_files_an_earlier_version_left() {
    let mut service = Service::installed();
    drop(service.start_and_open());
    let state = service.own.state.clone();
    let left = [
        TARGET,
        SETTINGS,
        STAMP,
        LOCK,
        "bridge-lockdown.json",
        "bridge-boottime.json",
        CRASH_RECORD,
        "bridge-target.json.unreadable.bak",
    ];
    let me = util::account::current_user_sid().unwrap();
    for name in left {
        let path = state.join(name);
        if !path.exists() {
            fs::write(&path, name).unwrap();
        }
        set_list(&path, &format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{me})"));
    }
    let others = state.join("notes.txt");
    fs::write(&others, "theirs").unwrap();
    let kept = || {
        let contents: Vec<_> = left.iter().map(|name| fs::read(state.join(name)).unwrap()).collect();
        // Without the flags: Windows reads entries as inherited only while the folder has the same ones.
        let who_may: Vec<_> = crate::test_support::dacl::aces(&access_of(&others))
            .into_iter()
            .map(|entry| (entry.trustee, entry.rights))
            .collect();
        (contents, who_may)
    };
    let before = kept();
    // As a store that was cut short leaves it.
    fs::hard_link(state.join(SETTINGS), state.join("bridge-settings.json.unreadable.bak")).unwrap();
    service.own.account = another_account();

    drop(service.start_and_open());

    let found = who_is_let_in(&state);
    for name in left {
        let (_, accounts) = found.iter().find(|(file, _)| file == name).unwrap();
        assert_eq!(accounts, &["AU", "BA", "SY"], "{name}");
    }
    assert_eq!(kept(), before);
}

/// What is no file, and a file that is going, cannot be read by anyone: it does not keep the folder with its owner.
#[cfg(target_os = "windows")]
#[skuld::test]
fn only_a_file_that_is_there_has_to_be_given_with_the_folder() {
    let dir = tempfile::tempdir().unwrap();
    let folder = Dir::open_to_take(dir.path()).unwrap();
    for name in ["there", "going"] {
        fs::write(dir.path().join(name), "").unwrap();
    }
    fs::create_dir(dir.path().join("a folder")).unwrap();
    let _marked = util::dir::testing::delete_pending(&dir.path().join("going"));
    // Without the restore privilege nobody may make that account an owner, so a file that has to be given fails.
    let give = |name: &str| {
        let give = || platform::give_file_of_the_folders_owner(&folder, OsStr::new(name), &another_account());
        util::dir::testing::as_unprivileged_thread(give)
    };

    give("there").unwrap_err();
    for name in ["going", "a folder", "nothing"] {
        give(name).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

/// On the elevated lane (the `TUN` label): only an elevated process can give a file to SYSTEM.
///
/// As an administrator who ran the bridge by hand on the service's folder leaves it. The service reads a person's file
/// only while they own the folder too.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN], serial = TUN)]
fn a_start_that_takes_an_administrators_folder_takes_their_files_too() {
    let service = Service::installed();
    drop(service.start_and_open());
    let state = &service.own.state;
    let folder = Dir::open_to_take(state).unwrap();
    let me = util::account::current_user_sid().unwrap();
    let list = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";
    let of_another = "bridge-boottime.json";
    let theirs = [SETTINGS, TARGET, STAMP, LOCK];
    let give = |name: &str, owner: &str| {
        let path = state.join(name);
        if !path.exists() {
            fs::write(&path, name).unwrap();
        }
        platform::privileged(|| folder.take_file(OsStr::new(name), &format!("O:{owner}{list}")))
            .unwrap()
            .unwrap();
    };
    for name in theirs {
        give(name, &me);
    }
    give(of_another, "AU");
    // No file is there to give: it does not keep the folder with them.
    fs::create_dir(state.join(CRASH_RECORD)).unwrap();
    folder
        .set_security(&format!("O:{me}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me})"))
        .unwrap();

    drop(service.start_and_open());

    let system = &service.own.account.0;
    assert_eq!(&platform::owner_sid(folder.file()).unwrap(), system);
    for name in theirs {
        let file = folder.open_file(OsStr::new(name), OpenFile::Read).unwrap();
        assert_eq!(&platform::owner_sid(&file).unwrap(), system, "{name}");
    }
    let file = folder.open_file(OsStr::new(of_another), OpenFile::Read).unwrap();
    assert_eq!(platform::owner_sid(&file).unwrap(), "S-1-5-11");
}

/// On the elevated lane (the `TUN` label): only an elevated process can make a folder SYSTEM's.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN], serial = TUN)]
fn a_folder_a_command_makes_has_no_entry_for_the_person_and_the_service_does_not_repair_it() {
    let service = Service::new();

    OuterFolders::of_a_log(service.own.clone(), &service.own.logs, true).unwrap();
    open_state(&service.own).unwrap();

    for folder in ALL {
        let open = Dir::open_to_take(service.path_of(folder)).unwrap();
        let right =
            platform::is_right_for_the_service(&open, FolderKind::Service(folder), &service.own.account).unwrap();
        assert!(right, "{folder:?}");
    }
}

// macOS ===============================================================================================================

/// `uchg` stops root too.
#[cfg(target_os = "macos")]
#[skuld::test]
fn flags_that_keep_a_file_from_being_changed_do_not_stop_a_repair() {
    use super::super::own_folders_tests::set_flags;
    let service = Service::with_wrong_state();
    fs::write(service.own.state.join(LOCK), "").unwrap();
    let_others_in(&service.own.root);
    let frozen = [SETTINGS, CRASH_RECORD, LOCK, "."].map(|name| service.own.state.join(name));
    for path in frozen.iter().chain([&service.own.root]) {
        set_flags(path, libc::UF_IMMUTABLE);
    }

    let repaired = service.try_start();
    for name in names(&service.own.state) {
        set_flags(&service.own.state.join(name), 0);
    }

    assert_eq!(
        kinds(&repaired.unwrap().repairs),
        [(ServiceFolder::Root, false), (ServiceFolder::State, false)]
    );
    assert!(!service.own.state.join(CRASH_RECORD).exists());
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
        let file = service.own.state.join(name);
        fs::write(&file, name).unwrap();
        fs::hard_link(&file, elsewhere.join(name)).unwrap();
        set_flags(&file, libc::UF_IMMUTABLE);
    }

    let repaired = service.try_start();
    let flags = moved.map(|name| fs::metadata(elsewhere.join(name)).unwrap().st_flags());
    for name in moved {
        set_flags(&elsewhere.join(name), 0);
    }

    assert_eq!(kinds(&repaired.unwrap().repairs), [(ServiceFolder::State, false)]);
    assert_eq!(flags, [libc::UF_IMMUTABLE; 2]);
    assert!(!service.own.state.join(CRASH_RECORD).exists());
    assert_eq!(fs::read_to_string(elsewhere.join(LOCK)).unwrap(), LOCK);
    service.assert_right();
}

/// The record is all that leads to the block of an older version.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_block_record_that_is_set_aside_leaves_one_of_holes_own() {
    use tun_engine::routing::failclosed::failclosed_state::{FailClosedState, STATE_FILE_NAME};
    use tun_engine::routing::failclosed::{pf_record, StateFile};
    let is_own = |service: &Service| match pf_record::read::<FailClosedState>(&service.own.state) {
        StateFile::Present(record) => record.pf_token.is_empty(),
        _ => false,
    };
    let service = Service::with_wrong_state();
    let record = service.own.state.join(STATE_FILE_NAME);
    fs::write(&record, "anything").unwrap();
    service.start();
    assert!(is_own(&service));

    // A take that was cut off between the two.
    fs::remove_file(&record).unwrap();
    let_others_in(&service.own.state);
    service.start();
    assert!(is_own(&service));

    let without = Service::with_wrong_state();
    without.start();
    assert!(!without.own.state.join(STATE_FILE_NAME).exists());
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn a_link_that_is_kept_from_being_changed_is_removed() {
    let service = Service::installed();
    service.plant(ServiceFolder::Root);
    super::super::own_folders_tests::set_flags(&service.own.root, libc::UF_IMMUTABLE);

    assert_eq!(kinds(&service.start().repairs), [(ServiceFolder::Root, true)]);
    service.assert_right();
}

// The lock comes before every change ==================================================================================

/// Something else than a file is at the lock file's name, and a program keeps it from being renamed.
#[cfg(target_os = "windows")]
#[skuld::test]
fn a_state_folder_whose_lock_cannot_be_had_is_not_changed() {
    let service = Service::with_wrong_state();
    fs::remove_file(service.own.state.join(LOCK)).unwrap();
    fs::create_dir(service.own.state.join(LOCK)).unwrap();
    let _pinned = super::super::own_folders_tests::pin(&service.own.state.join(LOCK));
    let before = (access_of(&service.own.state), names(&service.own.state));

    service.try_start().unwrap_err();

    assert_eq!((access_of(&service.own.state), names(&service.own.state)), before);
}
