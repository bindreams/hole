use std::fs;

use tempfile::TempDir;
use util::dir::testing::plant_link;

use super::*;

#[cfg(target_os = "macos")]
#[path = "own_folders_tests/macos_tests.rs"]
mod os;
#[cfg(target_os = "windows")]
#[path = "own_folders_tests/windows_tests.rs"]
mod os;

pub(crate) use os::pin;
#[cfg(target_os = "windows")]
pub(crate) use os::set_list;
pub(crate) use os::{access_of, let_others_in};
#[cfg(target_os = "macos")]
pub(crate) use os::{chmod, set_flags};
use os::{keep_from_changing, without_privileges, KEEP_THE_OWNER_OUT, OWNER};

/// A change to a folder, and what a failed test calls it.
type NamedChange = (&'static str, fn(&Path));

/// A bridge's two folders in a temporary one. Neither is there yet.
struct Run {
    _tmp: TempDir,
    state: PathBuf,
    logs: PathBuf,
}

impl Run {
    fn new() -> Run {
        let tmp = tempfile::tempdir().unwrap();
        let hole = tmp.path().join("above").join("hole");
        Run {
            state: hole.join("state"),
            logs: hole.join("logs"),
            _tmp: tmp,
        }
    }

    /// [`Run::new`] with both folders there, and others let into the state folder.
    fn with_wrong_state() -> Run {
        let run = Run::new();
        run.prepare(false).unwrap();
        let_others_in(&run.state);
        run
    }

    fn prepare(&self, chown: bool) -> Result<Vec<Taken>, FoldersError> {
        prepare(&self.state, &self.logs, OWNER, chown).map(|prepared| prepared.taken)
    }

    /// Takes the state folder, the one that is wrong.
    fn take(&self) -> Taken {
        let mut taken = self.prepare(true).unwrap();
        assert_eq!(taken.len(), 1, "{taken:?}");
        let taken = taken.remove(0);
        assert_a_bridge_starts_in(&taken.path);
        taken
    }
}

/// What every take is for.
fn assert_a_bridge_starts_in(folder: &Path) {
    BridgeLiveness::try_acquire(folder, OWNER)
        .unwrap()
        .expect("no one holds the lock");
}

/// The names in `folder`, sorted.
pub(crate) fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn refused(result: Result<Vec<Taken>, FoldersError>) -> (Vec<PathBuf>, Vec<UnsafeFolder>) {
    match result {
        Err(FoldersError {
            taken,
            begun,
            reason: Reason::Refused { wrong, unusable },
        }) => {
            assert_eq!((taken, begun), (vec![], None));
            (wrong.into_iter().map(|folder| folder.path).collect(), unusable)
        }
        other => panic!("not a refusal: {other:?}"),
    }
}

/// The folder a refused take found a bridge in.
fn in_use(reason: Reason) -> PathBuf {
    match reason {
        Reason::InUse(path) => path,
        other => panic!("no bridge was found: {other:?}"),
    }
}

/// The state folder at `path`, which is wrong, as a take that judged it holds it.
fn judged(path: &Path) -> (Dir, Taken) {
    match judge(None, path, FolderKind::State, OWNER) {
        Judged::Wrong(mismatch, folder) => (folder, Taken::nothing_yet(path, mismatch)),
        _ => panic!("the folder is there and wrong"),
    }
}

const LOCK: &str = crate::liveness::LOCK_FILE_NAME;

#[skuld::test]
fn missing_folders_are_made_and_the_next_run_finds_them_right() {
    let run = Run::new();

    assert_eq!(run.prepare(false).unwrap(), []);
    assert_eq!(run.prepare(false).unwrap(), []);

    assert!(run.state.is_dir() && run.logs.is_dir());
}

#[skuld::test]
fn a_folder_others_get_into_is_refused_and_nothing_is_made_or_changed() {
    let run = Run::with_wrong_state();
    fs::remove_dir(&run.logs).unwrap();
    fs::write(run.state.join("bridge-routes.json"), b"record").unwrap();
    let before = access_of(&run.state);

    assert_eq!(refused(run.prepare(false)), (vec![run.state.clone()], vec![]));

    assert!(!run.logs.exists());
    assert_eq!(access_of(&run.state), before);
    assert_eq!(names(&run.state), ["bridge-routes.json"]);
}

#[skuld::test]
fn every_wrong_folder_is_named_at_once() {
    let run = Run::with_wrong_state();
    let_others_in(&run.logs);

    assert_eq!(
        refused(run.prepare(false)),
        (vec![run.state.clone(), run.logs.clone()], vec![])
    );
}

#[skuld::test]
fn a_taken_folder_is_right_for_the_next_run() {
    let run = Run::with_wrong_state();

    assert_eq!(run.take().path, run.state);

    assert_eq!(run.prepare(false).unwrap(), []);
}

#[skuld::test]
fn holes_settings_in_a_taken_folder_are_taken_and_its_crash_records_set_aside() {
    let run = Run::with_wrong_state();
    for name in [
        "bridge-target.json",
        "bridge-settings.json",
        "bridge-routes.json",
        "bridge-routes.1.json",
        "bridge-plugins.json",
    ] {
        fs::write(run.state.join(name), name).unwrap();
    }
    fs::write(run.state.join("bridge-routes.json.set-aside"), b"an earlier one").unwrap();

    let taken = run.take();

    assert_eq!(taken.files, [LOCK, "bridge-target.json", "bridge-settings.json"]);
    assert_eq!(
        taken.set_aside,
        [
            ("bridge-routes.json".into(), "bridge-routes.json.set-aside.2".into()),
            ("bridge-plugins.json".into(), "bridge-plugins.json.set-aside".into()),
            ("bridge-routes.1.json".into(), "bridge-routes.1.json.set-aside".into()),
        ]
    );
    let read = |name: &str| fs::read_to_string(run.state.join(name)).unwrap();
    assert_eq!(read("bridge-target.json"), "bridge-target.json");
    assert_eq!(read("bridge-routes.json.set-aside.2"), "bridge-routes.json");
    assert_eq!(read("bridge-routes.json.set-aside"), "an earlier one");
    assert!(!run.state.join("bridge-routes.json").exists());
}

#[skuld::test]
fn a_backup_of_a_state_file_is_taken_with_the_folder_the_file_lives_in() {
    let run = Run::with_wrong_state();
    let_others_in(&run.logs);
    let of_the_target = "bridge-target.json.unreadable.bak";
    let of_the_marker = "update-in-progress.json.unreadable.2.bak";
    let of_neither = "notes.json.unreadable.bak";
    for folder in [&run.state, &run.logs] {
        for name in [of_the_target, of_the_marker, of_neither] {
            fs::write(folder.join(name), b"x").unwrap();
        }
    }

    let taken = run.prepare(true).unwrap();

    assert_eq!(taken[0].files, [LOCK, of_the_target, of_the_marker]);
    assert_eq!(taken[1].files, [LOCK, of_the_marker]);
}

/// Which names are one name is for the volume to say.
#[skuld::test]
fn a_file_is_holes_if_the_volume_opens_it_by_the_name_hole_uses() {
    for (holes, name) in [
        ("bridge-target.json", "BRIDGE-target.json"),
        ("bridge-startup.json", "bridge-\u{17f}tartup.json"),
    ] {
        let run = Run::with_wrong_state();
        let file = run.state.join(name);
        fs::write(&file, b"x").unwrap();
        let_others_in(&file);
        let before = access_of(&file);
        let is_holes = run.state.join(holes).exists();

        run.take();

        assert_eq!(access_of(&file) != before, is_holes, "{name}");
    }
}

/// `scripts/network-reset.py` reads this one back by its name.
#[skuld::test]
fn nothing_opens_by_the_name_of_the_superseded_dns_record_after_a_take() {
    for name in [
        "bridge-dns.superseded.json",
        "BRIDGE-dns.superseded.json",
        "bridge-dn\u{17f}.superseded.json",
    ] {
        let run = Run::with_wrong_state();
        fs::write(run.state.join(name), b"x").unwrap();

        run.take();

        assert!(!run.state.join("bridge-dns.superseded.json").exists(), "{name}");
    }
}

#[skuld::test]
fn what_is_not_holes_in_a_taken_folder_stays_as_it_is() {
    let run = Run::with_wrong_state();
    let file = run.state.join("notes.txt");
    let folder = run.state.join("photos");
    fs::write(&file, b"mine").unwrap();
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("bridge-target.json"), b"below").unwrap();
    for path in [&file, &folder] {
        let_others_in(path);
    }
    let inside = folder.join("bridge-target.json");
    let found = || [access_of(&file), access_of(&folder), access_of(&inside)];
    let before = found();

    let taken = run.take();

    assert_eq!(
        (taken.files, taken.set_aside, taken.left),
        (vec![LOCK.to_owned()], vec![], vec![])
    );
    assert_eq!(found(), before);
    assert_eq!(fs::read(&file).unwrap(), b"mine");
}

#[skuld::test]
fn a_second_name_of_a_file_is_left_as_it_is_and_named() {
    let run = Run::with_wrong_state();
    let elsewhere = run.logs.join("elsewhere");
    fs::write(&elsewhere, b"x").unwrap();
    fs::hard_link(&elsewhere, run.state.join("bridge-target.json")).unwrap();
    let before = access_of(&elsewhere);

    let taken = run.take();

    assert_eq!(taken.files, [LOCK]);
    assert_eq!(taken.left.len(), 1);
    assert_eq!(taken.left[0].0, "bridge-target.json");
    assert_eq!(access_of(&elsewhere), before);
}

#[skuld::test]
fn a_link_at_a_folders_name_is_refused_with_or_without_the_flag() {
    let run = Run::with_wrong_state();
    let real = run.state.with_file_name("real");
    fs::rename(&run.state, &real).unwrap();
    plant_link(&real, &run.state);
    let before = access_of(&real);

    for chown in [false, true] {
        assert_eq!(
            refused(run.prepare(chown)),
            (vec![], vec![unusable_folder(&run.state, Cause::Link)])
        );
    }

    assert_eq!(access_of(&real), before);
}

#[skuld::test]
fn one_folder_that_cannot_be_taken_keeps_the_other_from_being_taken() {
    let run = Run::with_wrong_state();
    fs::remove_dir(&run.logs).unwrap();
    fs::write(&run.logs, b"a file").unwrap();
    let before = access_of(&run.state);

    assert_eq!(
        refused(run.prepare(true)),
        (vec![], vec![unusable_folder(&run.logs, Cause::NotAFolder)])
    );

    assert_eq!(access_of(&run.state), before);
}

#[skuld::test]
fn a_take_that_was_cut_off_is_done_again() {
    let run = Run::with_wrong_state();
    fs::write(run.state.join("bridge-routes.json"), b"record").unwrap();
    platform::close(&judged(&run.state).0).unwrap();

    assert_eq!(refused(run.prepare(false)).0, vec![run.state.clone()]);
    assert_eq!(run.take().set_aside.len(), 1);

    assert_eq!(run.prepare(false).unwrap(), []);
}

#[skuld::test]
fn the_folder_of_a_running_bridge_is_not_taken_whichever_of_the_two_it_is() {
    let run = Run::new();
    run.prepare(false).unwrap();
    for folder in [&run.state, &run.logs] {
        let_others_in(folder);
        fs::write(folder.join("crash-bridge-1.marker"), b"record").unwrap();
        let running = BridgeLiveness::try_acquire(folder, OWNER).unwrap().unwrap();
        let before = (access_of(folder), names(folder));

        let error = run.prepare(true).unwrap_err();

        assert_eq!((error.taken, error.begun), (vec![], None));
        assert_eq!(in_use(error.reason), *folder);

        assert_eq!((access_of(folder), names(folder)), before);

        drop(running);
        run.take();
    }
}

#[skuld::test]
fn a_take_makes_the_lock_file_and_takes_one_that_is_there() {
    let run = Run::with_wrong_state();
    let lock = run.state.join(LOCK);

    assert_eq!(run.take().files, [LOCK]);
    let made = access_of(&lock);
    let_others_in(&run.state);
    let_others_in(&lock);

    assert_eq!(run.take().files, [LOCK]);
    assert_eq!(access_of(&lock), made);
}

/// Puts something that is no lock file of Hole's at the path `lock`, made of what the folder `elsewhere` holds.
type Plant = fn(elsewhere: &Path, lock: &Path);

#[skuld::test]
fn what_is_not_a_file_of_holes_alone_at_the_lock_files_name_is_moved_away_and_a_lock_file_made() {
    let plants: [(&str, Plant); 3] = [
        ("a second name of a file", |elsewhere, lock| {
            fs::hard_link(elsewhere.join("file"), lock).unwrap()
        }),
        ("a link", plant_link),
        ("a folder", |elsewhere, lock| {
            fs::create_dir(lock).unwrap();
            fs::copy(elsewhere.join("file"), lock.join("file")).map(drop).unwrap();
        }),
    ];
    for (what, plant) in plants {
        let run = Run::new();
        run.prepare(false).unwrap();
        let elsewhere = run.logs.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join("file"), b"mine").unwrap();
        plant(&elsewhere, &run.state.join(LOCK));
        let_others_in(&run.state);
        let found = || (access_of(&elsewhere), access_of(&elsewhere.join("file")));
        let before = found();

        let taken = run.take();

        let aside = format!("{LOCK}.set-aside");
        assert_eq!(taken.files, [LOCK], "{what}");
        assert_eq!(taken.set_aside, [(LOCK.to_owned(), aside.clone())], "{what}");
        assert_eq!(names(&run.state), [LOCK.to_owned(), aside], "{what}");
        assert_eq!(found(), before, "{what}");
        assert_eq!(names(&elsewhere), ["file"], "{what}");
        assert_eq!(fs::read(elsewhere.join("file")).unwrap(), b"mine", "{what}");
        assert_eq!(run.prepare(false).unwrap(), [], "{what}");
    }
}

#[skuld::test]
fn a_folder_whose_lock_file_cannot_be_made_stays_closed_and_that_is_said() {
    let run = Run::with_wrong_state();
    let lock = run.state.join(LOCK);
    fs::create_dir(&lock).unwrap();
    let _pin = pin(&lock);
    let was = access_of(&run.state);

    let error = run.prepare(true).unwrap_err();

    let told = error.instructions();
    let failure = format!("\nCould not take ownership of {}: ", lock.display());
    assert!(told.contains(&failure), "{told}");
    let begun = error.begun.unwrap();
    assert_ne!(Ok(begun.was), begun.now);
    assert_ne!(access_of(&run.state), was);
    assert_eq!(names(&run.state), [LOCK]);
}

#[skuld::test]
fn a_folder_its_owner_cannot_add_a_file_to_is_taken() {
    for (what, keep_the_owner_out) in KEEP_THE_OWNER_OUT {
        let run = Run::new();
        run.prepare(false).unwrap();
        fs::write(run.state.join("bridge-target.json"), b"x").unwrap();
        keep_the_owner_out(&run.state);

        assert_eq!(refused(run.prepare(false)), (vec![run.state.clone()], vec![]), "{what}");
        assert_eq!(run.take().files, [LOCK, "bridge-target.json"], "{what}");
    }
}

#[skuld::test]
fn a_take_that_waited_for_another_leaves_what_the_bridge_after_it_wrote() {
    let run = Run::with_wrong_state();
    // Judged wrong, and then another run takes the folder, starts in it and leaves a record.
    let (judged, mut taken) = judged(&run.state);
    run.take();
    fs::write(run.state.join("bridge-routes.json"), b"record").unwrap();
    let before = (access_of(&run.state), names(&run.state));

    take(FolderKind::State, OWNER, &judged, &mut taken).unwrap();

    assert!(taken.changed_nothing(), "{taken:?}");
    assert_eq!((access_of(&run.state), names(&run.state)), before);
}

/// Windows keeps the name of an open lock file.
#[cfg(unix)]
#[skuld::test]
fn a_lock_file_put_in_the_place_of_the_locked_one_before_the_folder_was_closed_is_the_one_that_counts() {
    let run = Run::with_wrong_state();
    let (folder, _) = judged(&run.state);
    let lock_and_remove = || {
        let lock = BridgeLiveness::try_acquire_in(&folder).unwrap();
        fs::remove_file(run.state.join(LOCK)).unwrap();
        lock
    };
    let take = |lock| {
        let (_, mut taken) = judged(&run.state);
        let done = take_locked(FolderKind::State, OWNER, &folder, lock, &mut taken);
        (done, taken)
    };
    let was = access_of(&run.state);

    let lock = lock_and_remove();
    let running = BridgeLiveness::try_acquire_in(&folder).unwrap().unwrap();
    let (refused, taken) = take(lock);
    assert_eq!(in_use(refused.unwrap_err()), run.state);
    assert!(taken.folder_changed);
    assert_ne!(access_of(&run.state), was);
    drop(running);

    let (done, taken) = take(lock_and_remove());
    done.unwrap();
    assert_eq!(taken.files, [LOCK]);
    assert_a_bridge_starts_in(&run.state);
}

#[skuld::test]
fn a_folder_closed_without_its_lock_stays_closed_when_a_bridge_is_found_and_that_is_said() {
    let run = Run::with_wrong_state();
    let (folder, mut taken) = judged(&run.state);
    let _running = BridgeLiveness::try_acquire_in(&folder).unwrap().unwrap();
    let was = access_of(&run.state);

    let refused = take_locked(FolderKind::State, OWNER, &folder, None, &mut taken);

    assert_eq!(in_use(refused.unwrap_err()), run.state);
    assert!(taken.folder_changed && !taken.lock_file_made);
    let now = access_of(&run.state);
    platform::close(&folder).unwrap();
    assert_eq!(access_of(&run.state), now);
    assert_ne!(now, was);

    // The next one finds the bridge before it closes the folder, and has nothing to say about a change.
    let error = run.prepare(true).unwrap_err();
    assert_eq!((error.taken, error.begun), (vec![], None));
    assert_eq!(in_use(error.reason), run.state);
    assert_eq!(access_of(&run.state), now);
}

#[skuld::test]
fn a_take_that_may_not_change_the_folder_says_nothing_about_a_change() {
    let run = Run::with_wrong_state();
    fs::write(run.state.join(LOCK), b"").unwrap();
    let _kept = keep_from_changing(&run.state);
    let before = access_of(&run.state);

    // Not through `prepare`, which enables the privileges that pass over an access list.
    let (done, taken) = without_privileges(|| {
        let (folder, mut taken) = judged(&run.state);
        (take(FolderKind::State, OWNER, &folder, &mut taken), taken)
    });

    match done {
        Err(Reason::NotTaken { path, error }) => {
            assert_eq!(
                (path, error.kind()),
                (run.state.clone(), io::ErrorKind::PermissionDenied)
            );
        }
        other => panic!("it was taken: {other:?}"),
    }
    assert!(taken.changed_nothing(), "{taken:?}");
    assert_eq!(access_of(&run.state), before);
}

#[skuld::test]
fn a_take_that_may_not_change_the_folder_says_that_it_made_a_lock_file() {
    let run = Run::with_wrong_state();
    let _kept = keep_from_changing(&run.state);
    let before = access_of(&run.state);

    let (done, taken) = without_privileges(|| {
        let (folder, mut taken) = judged(&run.state);
        (take(FolderKind::State, OWNER, &folder, &mut taken), taken)
    });

    done.unwrap_err();
    assert_eq!(access_of(&run.state), before);
    assert!(!taken.folder_changed);
    // macOS lets nobody add a file to a folder that cannot be changed.
    assert_eq!(taken.lock_file_made, run.state.join(LOCK).exists(), "{taken:?}");
}

#[skuld::test]
fn a_taken_log_folder_keeps_the_files_of_a_state_folder() {
    let run = Run::new();
    run.prepare(false).unwrap();
    let_others_in(&run.logs);
    let of_a_state_folder = ["bridge-routes.json", "bridge-target.json"].map(|name| run.logs.join(name));
    let of_a_log_folder = ["bridge.log", "crash-bridge-1.marker"].map(|name| run.logs.join(name));
    for file in of_a_state_folder.iter().chain(&of_a_log_folder) {
        fs::write(file, b"x").unwrap();
        let_others_in(file);
    }
    let before = of_a_state_folder.each_ref().map(|file| access_of(file));

    let taken = run.take();

    assert_eq!(taken.files, [LOCK, "bridge.log"]);
    assert_eq!(
        taken.set_aside,
        [("crash-bridge-1.marker".into(), "crash-bridge-1.marker.set-aside".into())]
    );
    assert_eq!(of_a_state_folder.each_ref().map(|file| access_of(file)), before);
}

#[skuld::test]
fn a_crash_record_with_the_longest_name_a_file_can_have_is_set_aside() {
    let run = Run::with_wrong_state();
    let long = |last: &str| format!("crash-{}{last}.marker", "x".repeat(255 - "crash-1.marker".len()));
    for name in [long("1"), long("2")] {
        fs::write(run.state.join(&name), &name).unwrap();
    }

    let taken = run.take();

    assert_eq!(taken.set_aside.len(), 2, "{taken:?}");
    for (from, to) in &taken.set_aside {
        assert_eq!(fs::read_to_string(run.state.join(to)).unwrap(), *from);
        assert!(!run.state.join(from).exists());
    }
}

#[skuld::test]
fn a_crash_record_that_cannot_be_renamed_ends_the_take_which_says_what_it_did_until_then() {
    let run = Run::with_wrong_state();
    let_others_in(&run.logs);
    fs::write(run.state.join("bridge-target.json"), b"x").unwrap();
    fs::write(run.logs.join("bridge.log"), b"x").unwrap();
    let record = run.logs.join("crash-bridge-1.marker");
    fs::write(&record, b"x").unwrap();
    let _pin = pin(&record);

    let told = run.prepare(true).unwrap_err().instructions();

    let lines: Vec<&str> = told.lines().collect();
    let at = |start: String| {
        let line = lines.iter().position(|line| line.starts_with(&start));
        line.unwrap_or_else(|| panic!("no line starts with {start:?}: {told}"))
    };
    let state = at(format!("Took ownership of {}: it was", run.state.display()));
    assert!(lines[state + 1].contains("bridge-target.json"), "{told}");
    let logs = at(format!("Began to take ownership of {}: it was", run.logs.display()));
    assert!(lines[logs + 1].contains("bridge.log"), "{told}");
    let failure = at(format!("Could not take ownership of {}: ", record.display()));
    assert!(state < logs && logs < failure, "{told}");
}

#[skuld::test]
fn what_nothing_reads_at_a_crash_records_name_is_left_when_it_cannot_be_renamed() {
    let run = Run::with_wrong_state();
    let folder = run.state.join("bridge-routes.json");
    fs::create_dir(&folder).unwrap();
    let _pin = pin(&folder);

    let taken = run.take();

    assert_eq!(taken.set_aside, []);
    let (name, why) = &taken.left[0];
    assert_eq!((taken.left.len(), name.as_str()), (1, "bridge-routes.json"));
    let error = why.strip_prefix("the file is not a regular file, and it could not be renamed: ");
    assert!(error.is_some_and(|error| !error.is_empty()), "{why}");
}

/// Whatever is made in the temporary folder, on the way to another folder too, others get into.
fn an_open_temp_dir() -> TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let_others_in(tmp.path());
    tmp
}

/// The state files are opened by path.
#[skuld::test]
fn a_bridge_does_not_start_if_the_state_folder_was_replaced_after_it_was_judged() {
    let run = Run::new();
    let state = prepare(&run.state, &run.logs, OWNER, false).unwrap().state;
    drop(state.lock(OWNER).unwrap());
    fs::rename(&run.state, run.state.with_file_name("moved")).unwrap();
    fs::create_dir(&run.state).unwrap();

    let error = state.lock(OWNER).map(drop).unwrap_err();

    let reason = error.downcast_ref::<Reason>();
    assert!(
        matches!(reason, Some(Reason::Replaced(path)) if *path == run.state),
        "{error:?}"
    );
    assert_eq!(names(&run.state), [""; 0]);
}

#[skuld::test]
fn nested_folders_are_made_and_taken_from_the_top_however_they_are_spelled() {
    for (upper, lower) in [
        (FolderKind::Logs, FolderKind::State),
        (FolderKind::State, FolderKind::Logs),
    ] {
        // Two folders where the volume tells the spellings apart.
        for spelled in ["upper", "Upper"] {
            let tmp = an_open_temp_dir();
            let above = tmp.path().join("hole");
            let top = above.join("upper");
            let below = above.join(spelled).join("lower");
            let (state, logs) = match upper {
                FolderKind::State => (&top, &below),
                _ => (&below, &top),
            };
            let prepare = |chown| prepare(state, logs, OWNER, chown).map(|prepared| prepared.taken);

            assert_eq!(prepare(false).unwrap(), [], "{lower:?} in {upper:?}, {spelled}");
            assert_eq!(prepare(false).unwrap(), [], "{lower:?} in {upper:?}, {spelled}");

            let_others_in(&top);
            let_others_in(&below);
            let taken: Vec<PathBuf> = prepare(true).unwrap().into_iter().map(|taken| taken.path).collect();
            if top.join("lower").exists() {
                assert_eq!(taken, [top.clone(), below.clone()], "{lower:?} in {upper:?}, {spelled}");
            }
            assert_eq!(prepare(false).unwrap(), [], "{lower:?} in {upper:?}, {spelled}");
        }
    }
}

#[skuld::test]
fn a_missing_folder_another_ones_path_leads_through_by_a_link_is_made_first() {
    let tmp = an_open_temp_dir();
    let logs = tmp.path().join("hole").join("logs");
    let elsewhere = tempfile::tempdir().unwrap();
    plant_link(&logs, &elsewhere.path().join("link"));
    let state = elsewhere.path().join("link").join("state");

    let taken = prepare(&state, &logs, OWNER, false).unwrap().taken;

    assert_eq!(taken, []);
    assert!(logs.join("state").is_dir());
}

#[skuld::test]
fn one_folder_can_be_both() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("both");
    fs::create_dir(tmp.path().join("a")).unwrap();
    // By one path, and by two.
    for logs in [state.clone(), tmp.path().join("a").join("..").join("both")] {
        let prepare = |chown| prepare(&state, &logs, OWNER, chown).map(|prepared| prepared.taken);

        assert_eq!(prepare(false).unwrap(), []);
        let_others_in(&state);
        fs::write(state.join("bridge.log"), b"x").unwrap();
        fs::write(state.join("bridge-routes.json"), b"x").unwrap();
        assert_eq!(
            refused(prepare(false)),
            (vec![state.clone()], vec![]),
            "it is named once"
        );
        let taken = prepare(true).unwrap();
        assert_eq!(taken.len(), 1, "{taken:?}");
        assert_eq!(taken[0].path, state);
        assert_eq!(taken[0].files, [LOCK, "bridge.log"]);
        assert_eq!(taken[0].set_aside.len(), 1);
        assert_eq!(prepare(false).unwrap(), []);
        fs::remove_dir_all(&state).unwrap();
    }
}

// Texts ===============================================================================================================

fn mismatch(is: &str, should: &str) -> Mismatch {
    Mismatch {
        is: is.to_owned(),
        should: should.to_owned(),
        others_could_change: true,
        administrators_unlisted: None,
    }
}

fn nothing_yet(is: &str) -> Taken {
    Taken::nothing_yet(Path::new("/var/db"), mismatch(is, "bob:bob rwx------"))
}

#[skuld::test]
fn the_refusal_names_each_folder_and_the_flag() {
    let error = Reason::Refused {
        wrong: vec![
            WrongFolder {
                path: "/var/db".into(),
                mismatch: mismatch("alice:alice rwxr-x---", "bob:bob rwx------"),
            },
            WrongFolder {
                path: "/var/log".into(),
                mismatch: mismatch("root:wheel rwxr-xr-x", "bob:bob rwxr-xr-x"),
            },
        ],
        unusable: vec![],
    };

    assert_eq!(
        error.instructions(),
        "The following directories have the wrong permissions:\n\
         /var/db: alice:alice rwxr-x--- instead of bob:bob rwx------\n\
         /var/log: root:wheel rwxr-xr-x instead of bob:bob rwxr-xr-x\n\
         The command has been aborted for safety reasons. Use `--chown-dirs` to take ownership of the directories \
         automatically."
    );
}

#[skuld::test]
fn the_refusal_of_a_folder_the_flag_does_nothing_about_does_not_name_it() {
    let error = Reason::Refused {
        wrong: vec![],
        unusable: vec![unusable_folder(Path::new("/x"), Cause::NotAFolder)],
    };

    assert_eq!(
        error.instructions(),
        "Hole cannot use the following directories:\n\
         /x: it is not a folder; move it away.\n\
         The command has been aborted for safety reasons."
    );
}

#[skuld::test]
fn the_warning_says_all_that_was_changed_and_what_was_not() {
    let taken = Taken {
        now: Ok("bob:bob rwx------".into()),
        folder_changed: true,
        files: vec!["bridge-target.json".into(), "bridge-startup.json".into()],
        set_aside: vec![("bridge-routes.json".into(), "bridge-routes.json.set-aside".into())],
        left: vec![("bridge.log".into(), "a second name".into())],
        ..nothing_yet("alice:alice rwxr-x---")
    };

    assert_eq!(
        taken.summary(),
        "Took ownership of /var/db: it was alice:alice rwxr-x---, and is now bob:bob rwx------.\n  \
         Took these files in it: bridge-target.json, bridge-startup.json\n  \
         Set aside these, which are not used: bridge-routes.json is now bridge-routes.json.set-aside\n  \
         Left these as they are: bridge.log (a second name)"
    );
}

#[skuld::test]
fn a_take_cut_off_by_a_running_bridge_says_what_the_folder_was_and_is_now() {
    let error = FoldersError {
        taken: vec![],
        begun: Some(Box::new(Taken {
            now: Ok("bob:bob rwx-----T".into()),
            folder_changed: true,
            ..nothing_yet("bob:bob r-xr-xr-x")
        })),
        reason: Reason::InUse("/var/db".into()),
    };

    assert_eq!(
        error.instructions(),
        "Began to take ownership of /var/db: it was bob:bob r-xr-xr-x, and is now bob:bob rwx-----T.\n\
         A bridge is running in /var/db. The command has been aborted. That bridge may have no access to its files now. \
         End it and run the command again."
    );
}

#[skuld::test]
fn what_cannot_be_read_after_a_take_was_cut_off_is_said_beside_the_reason() {
    let error = FoldersError {
        taken: vec![],
        begun: Some(Box::new(Taken {
            now: Err(io::Error::other("the volume is gone").into()),
            folder_changed: true,
            ..nothing_yet("bob:bob r-xr-xr-x")
        })),
        reason: Reason::InUse("/var/db".into()),
    };

    assert_eq!(
        error.instructions(),
        "Began to take ownership of /var/db: it was bob:bob r-xr-xr-x, and what it is now cannot be read (the volume \
         is gone).\n\
         A bridge is running in /var/db. The command has been aborted. That bridge may have no access to its files now. \
         End it and run the command again."
    );
}

#[skuld::test]
fn a_folder_in_which_only_the_lock_file_was_made_is_not_said_to_be_taken() {
    let error = FoldersError {
        taken: vec![],
        begun: Some(Box::new(Taken {
            lock_file_made: true,
            ..nothing_yet("alice:alice rwxrwxrwx")
        })),
        reason: not_taken(Path::new("/var/db"), io::Error::other("denied")),
    };

    assert_eq!(
        error.instructions(),
        "Left /var/db as it was.\n  \
         Made bridge-liveness.lock in it\n\
         Could not take ownership of /var/db: denied. The command has been aborted."
    );
}

#[skuld::test]
fn a_folder_that_is_still_wrong_and_one_that_cannot_be_read_are_told_apart() {
    let still = still_wrong(
        Path::new("/var/db"),
        mismatch("alice:alice rwxrwxrwx", "bob:bob rwx------"),
    );
    let unreadable = Reason::Unreadable {
        path: "/var/db".into(),
        error: io::Error::other("the volume is gone").into(),
    };

    assert_eq!(
        still.instructions(),
        "/var/db is still alice:alice rwxrwxrwx instead of bob:bob rwx------. The command has been aborted."
    );
    assert_eq!(
        unreadable.instructions(),
        "Could not read who owns /var/db and who has access to it: the volume is gone. The command has been aborted."
    );
}

#[skuld::test]
fn administrators_that_could_not_be_listed_are_told_of_with_the_folder() {
    let mismatch = Mismatch {
        administrators_unlisted: Some(io::Error::other("no answer").into()),
        ..mismatch("owned by alice", "owned by bob")
    };
    let why =
        "The members of the Administrators group could not be listed (no answer), so an account that may be one of \
               them counts as another account.";
    let wrong = WrongFolder {
        path: "/var/db".into(),
        mismatch: mismatch.clone(),
    };
    let refused = Reason::Refused {
        wrong: vec![wrong.clone()],
        unusable: vec![],
    };
    let taken = Taken {
        folder_changed: true,
        ..Taken::nothing_yet(Path::new("/var/db"), mismatch)
    };

    for told in [
        refused.instructions(),
        taken.summary(),
        Reason::StillWrong(Box::new(wrong)).instructions(),
    ] {
        assert!(told.contains(why), "{told}");
    }
}

/// Between the look at the folder above and the open of the folder itself, someone else can put a link in its way.
#[skuld::test]
fn a_folder_is_looked_up_in_the_open_folder_above_wherever_the_path_leads() {
    let tmp = tempfile::tempdir().unwrap();
    let [root, moved, other] = ["hole", "moved", "other"].map(|name| tmp.path().join(name));
    for folder in [&root, &other] {
        fs::create_dir_all(folder.join("state")).unwrap();
    }
    let above = Dir::open_to_take(&root).unwrap();
    let state = root.join("state");
    fs::rename(&root, &moved).unwrap();
    plant_link(&other, &root);

    let Ok(Found::Folder(found)) = find_in(Some(&above), &state) else {
        panic!("it is there");
    };

    let expected = Dir::open_to_take(&moved.join("state")).unwrap();
    assert_eq!(FileId::of(found.file()).unwrap(), FileId::of(expected.file()).unwrap());
}
