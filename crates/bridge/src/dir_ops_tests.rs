use super::*;
use crate::test_support::macos_files::{access_list_of, add_to_access_list, me, run, USER};
use crate::unsafe_folders::Cause;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

const NAME: &str = "com.hole.bridge";
/// What a write of [`NAME`] cut short leaves.
const LEFT_TEMP: &str = ".com.hole.bridge.4242.0.tmp";

fn folder_with_mode(root: &Path, mode: u32) -> PathBuf {
    let folder = root.join("PrivilegedHelperTools");
    fs::create_dir(&folder).unwrap();
    fs::set_permissions(&folder, fs::Permissions::from_mode(mode)).unwrap();
    folder
}

/// Writes [`NAME`] in `folder`, as an install and an update do.
fn write_in(folder: &Path) -> io::Result<()> {
    let [file] = OwnedFile::open([&folder.join(NAME)], me())?;
    file.write(b"helper", 0o755)
}

fn refused<T>(result: io::Result<T>) -> UnsafeFolders {
    let err = result.err().expect("the folder is refused");
    util::error::find::<UnsafeFolders>(&err)
        .unwrap_or_else(|| panic!("not an UnsafeFolders: {err:?}"))
        .clone()
}

fn for_the_service(folders: Vec<UnsafeFolder>) -> UnsafeFolders {
    UnsafeFolders {
        purpose: Purpose::Service,
        folders,
    }
}

fn names(folder: &Path) -> Vec<String> {
    let mut found: Vec<String> = fs::read_dir(folder)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    found.sort();
    found
}

#[skuld::test]
fn a_folder_others_may_write_is_refused_and_nothing_is_written_in_it() {
    for mode in [0o777, 0o775, 0o757, 0o1777] {
        let tmp = tempfile::tempdir().unwrap();
        let folder = folder_with_mode(tmp.path(), mode);

        let refusal = refused(write_in(&folder));

        let expected = UnsafeFolder {
            path: folder.clone(),
            causes: vec![Cause::Mode { mode }],
        };
        assert_eq!(refusal, for_the_service(vec![expected]), "{mode:o}");
        assert!(names(&folder).is_empty(), "{mode:o}: {:?}", names(&folder));
    }
}

#[skuld::test]
fn a_folder_someone_else_owns_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = folder_with_mode(tmp.path(), 0o755);
    // Root is trusted whoever is expected, so as root the folder is given away.
    if me().0 == 0 {
        std::os::unix::fs::chown(&folder, Some(USER), Some(USER)).unwrap();
    }
    let uid = fs::metadata(&folder).unwrap().uid();

    let refusal = refused(OwnedFile::open([&folder.join(NAME)], (uid + 1, me().1)));

    let found = refusal
        .folders
        .iter()
        .find(|found| found.path == folder)
        .expect("the folder is named");
    assert_eq!(found.causes, [Cause::Owner { uid }]);
}

/// The owner, mode, access list and names of `folder`: what a refusal leaves as it was.
fn as_found(folder: &Path) -> (u32, u32, u32, Vec<String>, Vec<String>) {
    let meta = fs::metadata(folder).unwrap();
    (
        meta.uid(),
        meta.gid(),
        meta.mode(),
        access_list_of(folder),
        names(folder),
    )
}

#[skuld::test]
fn a_folder_others_can_change_is_refused_and_left_as_it_is() {
    for (mode, entry, cause) in [
        (0o777, None, Cause::Mode { mode: 0o777 }),
        (0o755, Some("everyone allow add_file,delete_child"), Cause::AccessList),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let folder = tmp.path().join("folder");
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("record"), b"x").unwrap();
        fs::set_permissions(&folder, fs::Permissions::from_mode(mode)).unwrap();
        if let Some(entry) = entry {
            add_to_access_list(&folder, entry);
        }
        let before = as_found(&folder);

        let refusal = refused(OwnedFile::open([&folder.join(NAME)], me()));

        let expected = UnsafeFolder {
            path: folder.clone(),
            causes: vec![cause.clone()],
        };
        assert_eq!(refusal, for_the_service(vec![expected]), "{cause:?}");
        assert_eq!(as_found(&folder), before, "{cause:?}");
    }
}

/// `Library` under `root`, the folder the system folders are in.
fn library_with_mode(root: &Path, mode: u32) -> PathBuf {
    let library = root.join("Library");
    fs::create_dir(&library).unwrap();
    fs::set_permissions(&library, fs::Permissions::from_mode(mode)).unwrap();
    library
}

fn unsafe_by_mode(path: &Path, mode: u32) -> UnsafeFolder {
    UnsafeFolder {
        path: path.to_path_buf(),
        causes: vec![Cause::Mode { mode }],
    }
}

#[skuld::test]
fn a_folder_above_that_others_can_change_is_refused_and_left_as_it_is() {
    for (mode, entry, cause) in [
        (0o777, None, Cause::Mode { mode: 0o777 }),
        (0o755, Some("everyone allow add_file,delete_child"), Cause::AccessList),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let library = library_with_mode(tmp.path(), mode);
        let folder = folder_with_mode(&library, 0o755);
        if let Some(entry) = entry {
            add_to_access_list(&library, entry);
        }
        let before = (as_found(&library), as_found(&folder));

        let refusal = refused(OwnedFile::open([&folder.join(NAME)], me()));

        let expected = UnsafeFolder {
            path: library.clone(),
            causes: vec![cause.clone()],
        };
        assert_eq!(refusal, for_the_service(vec![expected]), "{cause:?}");
        assert_eq!((as_found(&library), as_found(&folder)), before, "{cause:?}");
    }
}

#[skuld::test]
fn nothing_is_made_below_a_refused_folder_and_it_is_named_once() {
    let tmp = tempfile::tempdir().unwrap();
    let library = library_with_mode(tmp.path(), 0o777);
    let helper = library.join("PrivilegedHelperTools").join(NAME);
    let plist = library.join("LaunchDaemons").join(NAME);

    let refusal = refused(OwnedFile::open([&helper, &plist], me()));

    assert_eq!(refusal, for_the_service(vec![unsafe_by_mode(&library, 0o777)]));
    assert!(names(&library).is_empty(), "{:?}", names(&library));
}

#[skuld::test]
fn the_folders_below_a_refused_one_are_reported_with_it_when_they_are_there() {
    let tmp = tempfile::tempdir().unwrap();
    let library = library_with_mode(tmp.path(), 0o777);
    let helpers = folder_with_mode(&library, 0o775);
    let daemons = library.join("LaunchDaemons");

    let refusal = refused(OwnedFile::open([&helpers.join(NAME), &daemons.join(NAME)], me()));

    let expected = [unsafe_by_mode(&library, 0o777), unsafe_by_mode(&helpers, 0o775)];
    assert_eq!(refusal, for_the_service(expected.to_vec()));
    assert!(!daemons.exists(), "a folder was made");
}

/// Something wrong with a folder other than who may change it.
#[derive(Debug, Clone, Copy)]
enum Problem {
    Link,
    DanglingLink,
    File,
    Unopenable,
    /// A link the walk does not follow.
    LinkToASystemFolder,
}

/// Puts `problem` at `folder`, what a link leads to at `elsewhere`, and returns the cause it is.
fn plant(problem: Problem, folder: &Path, elsewhere: &Path) -> Cause {
    match problem {
        Problem::Link | Problem::DanglingLink => {
            if let Problem::Link = problem {
                fs::create_dir(elsewhere).unwrap();
            }
            std::os::unix::fs::symlink(elsewhere, folder).unwrap();
            Cause::Link
        }
        Problem::File => {
            fs::write(folder, b"x").unwrap();
            Cause::NotAFolder
        }
        Problem::Unopenable => {
            fs::create_dir(folder).unwrap();
            fs::set_permissions(folder, fs::Permissions::from_mode(0o000)).unwrap();
            Cause::Unreadable(io::Error::from_raw_os_error(libc::EACCES).into())
        }
        Problem::LinkToASystemFolder => {
            assert_eq!(fs::metadata("/usr").unwrap().uid(), 0);
            std::os::unix::fs::symlink("/usr", folder).unwrap();
            Cause::Link
        }
    }
}

/// Whatever is wrong with a folder below the one above, its neighbours are looked at and named with it.
#[skuld::test]
fn every_problem_with_every_folder_is_reported_at_once_and_nothing_is_made() {
    assert_ne!(me().0, 0, "root opens a folder of any mode");
    for problem in [Problem::Link, Problem::DanglingLink, Problem::File, Problem::Unopenable] {
        for (bad_first, library_mode) in [(true, 0o755), (false, 0o755), (true, 0o777), (false, 0o777)] {
            let case = format!("{problem:?}, first: {bad_first}, library: {library_mode:o}");
            let tmp = tempfile::tempdir().unwrap();
            let library = library_with_mode(tmp.path(), library_mode);
            let elsewhere = tmp.path().join("elsewhere");
            let bad = library.join("PrivilegedHelperTools");
            let cause = plant(problem, &bad, &elsewhere);
            let open_to_all = library.join("LaunchDaemons");
            fs::create_dir(&open_to_all).unwrap();
            fs::set_permissions(&open_to_all, fs::Permissions::from_mode(0o775)).unwrap();
            let missing = library.join("Missing");
            let mut expected = vec![
                UnsafeFolder {
                    path: bad.clone(),
                    causes: vec![cause],
                },
                unsafe_by_mode(&open_to_all, 0o775),
            ];
            if !bad_first {
                expected.reverse();
            }
            let [first, second] = [0, 1].map(|i| expected[i].path.join(NAME));
            if library_mode == 0o777 {
                expected.insert(0, unsafe_by_mode(&library, library_mode));
            }

            let refusal = refused(OwnedFile::open([&missing.join(NAME), &first, &second], me()));

            assert_eq!(refusal, for_the_service(expected), "{case}");
            assert!(!missing.exists(), "{case}: a folder was made");
            // So that the temporary folder can be removed.
            if let Problem::Unopenable = problem {
                fs::set_permissions(&bad, fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
    }
}

/// What is below such a folder above cannot be reached, or what is reached is not below it.
#[skuld::test]
fn nothing_below_a_folder_above_that_is_not_reached_is_looked_at() {
    assert_ne!(me().0, 0, "root opens a folder of any mode");
    for problem in [
        Problem::Link,
        Problem::LinkToASystemFolder,
        Problem::DanglingLink,
        Problem::File,
        Problem::Unopenable,
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let library = tmp.path().join("Library");
        let elsewhere = tmp.path().join("elsewhere");
        let cause = plant(problem, &library, &elsewhere);
        // A bad folder where the followed link leads.
        if let Problem::Link = problem {
            folder_with_mode(&elsewhere, 0o777);
        }
        let helper = library.join("PrivilegedHelperTools").join(NAME);
        let plist = library.join("LaunchDaemons").join(NAME);

        let refusal = refused(OwnedFile::open([&helper, &plist], me()));

        // So that the temporary folder can be removed.
        if let Problem::Unopenable = problem {
            fs::set_permissions(&library, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let expected = UnsafeFolder {
            path: library,
            causes: vec![cause],
        };
        assert_eq!(refusal, for_the_service(vec![expected]), "{problem:?}");
        if let Problem::Link = problem {
            assert_eq!(names(&elsewhere), ["PrivilegedHelperTools"]);
        }
    }
}

/// What a link at a folder's own name leads to is not in the folder above that was checked.
#[skuld::test]
fn a_link_at_a_folders_name_is_refused_and_nothing_is_written_through_it() {
    for target_is_there in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let library = library_with_mode(tmp.path(), 0o755);
        let target = tmp.path().join("elsewhere");
        if target_is_there {
            fs::create_dir(&target).unwrap();
        }
        let folder = library.join("PrivilegedHelperTools");
        std::os::unix::fs::symlink(&target, &folder).unwrap();

        let refusal = refused(write_in(&folder));

        let expected = UnsafeFolder {
            path: folder,
            causes: vec![Cause::Link],
        };
        assert_eq!(refusal, for_the_service(vec![expected]), "{target_is_there}");
        match target_is_there {
            true => assert!(names(&target).is_empty(), "{:?}", names(&target)),
            false => assert!(!target.exists(), "a folder was made through the link"),
        }
    }
}

#[skuld::test]
fn a_link_at_the_name_of_the_folder_above_is_refused_too() {
    let tmp = tempfile::tempdir().unwrap();
    let elsewhere = library_with_mode(tmp.path(), 0o755);
    let folder = folder_with_mode(&elsewhere, 0o755);
    let library = tmp.path().join("LinkedLibrary");
    std::os::unix::fs::symlink(&elsewhere, &library).unwrap();

    let refusal = refused(write_in(&library.join("PrivilegedHelperTools")));

    let expected = UnsafeFolder {
        path: library,
        causes: vec![Cause::Link],
    };
    assert_eq!(refusal, for_the_service(vec![expected]));
    assert!(names(&folder).is_empty(), "{:?}", names(&folder));
}

#[skuld::test]
fn a_folder_that_cannot_be_made_is_named_and_none_is_made_after_it() {
    assert_ne!(me().0, 0, "root makes a folder whatever the mode");
    let tmp = tempfile::tempdir().unwrap();
    let library = library_with_mode(tmp.path(), 0o555);
    let helpers = library.join("PrivilegedHelperTools");
    let daemons = library.join("LaunchDaemons");

    let refusal = refused(OwnedFile::open([&helpers.join(NAME), &daemons.join(NAME)], me()));

    fs::set_permissions(&library, fs::Permissions::from_mode(0o755)).unwrap();
    let expected = UnsafeFolder {
        path: helpers,
        causes: vec![Cause::NotMade(io::Error::from_raw_os_error(libc::EACCES).into())],
    };
    assert_eq!(refusal, for_the_service(vec![expected]));
    assert!(names(&library).is_empty(), "{:?}", names(&library));
}

#[skuld::test]
fn a_missing_folder_above_that_cannot_be_made_is_the_one_named() {
    assert_ne!(me().0, 0, "root makes a folder whatever the mode");
    let tmp = tempfile::tempdir().unwrap();
    let top = tmp.path().join("top");
    fs::create_dir(&top).unwrap();
    fs::set_permissions(&top, fs::Permissions::from_mode(0o555)).unwrap();
    let library = top.join("Library");

    let refusal = refused(write_in(&library.join("PrivilegedHelperTools")));

    fs::set_permissions(&top, fs::Permissions::from_mode(0o755)).unwrap();
    let expected = UnsafeFolder {
        path: library,
        causes: vec![Cause::NotMade(io::Error::from_raw_os_error(libc::EACCES).into())],
    };
    assert_eq!(refusal, for_the_service(vec![expected]));
    assert!(names(&top).is_empty(), "{:?}", names(&top));
}

/// A new folder takes on the entries its own folder passes down, whatever its mode says, and the making clears them.
#[skuld::test]
fn a_folder_that_is_made_keeps_no_entry_its_own_folder_passed_down() {
    let tmp = tempfile::tempdir().unwrap();
    add_to_access_list(tmp.path(), "everyone allow add_file,file_inherit,directory_inherit");
    let library = tmp.path().join("Library");
    let folder = library.join("PrivilegedHelperTools");

    write_in(&folder).unwrap();

    for made in [&library, &folder, &folder.join(NAME)] {
        assert!(access_list_of(made).is_empty(), "{made:?}: {:?}", access_list_of(made));
    }
}

/// What appears at a missing folder's name between the look and the making reaches [`make`] as a name that is taken.
/// Only root can give a folder away. Nothing reports that it stayed the test's own but the look at the folder made.
#[skuld::test]
fn a_folder_that_could_not_be_given_to_its_owner_is_refused_and_nothing_is_made_in_it() {
    assert_ne!(me().0, 0, "root can give a folder to anyone");
    let tmp = tempfile::tempdir().unwrap();
    let library = tmp.path().join("Library");

    let refusal = refused(OwnedFile::open(
        [&library.join("PrivilegedHelperTools").join(NAME)],
        (0, 0),
    ));

    let expected = UnsafeFolder {
        path: library.clone(),
        causes: vec![Cause::Owner { uid: me().0 }],
    };
    assert_eq!(refusal, for_the_service(vec![expected]));
    assert!(names(&library).is_empty(), "{:?}", names(&library));
}

#[skuld::test]
fn a_folder_that_has_taken_the_name_is_judged_and_left_as_it_is() {
    for (mode, causes) in [(0o777, Some(vec![Cause::Mode { mode: 0o777 }])), (0o700, None)] {
        let tmp = tempfile::tempdir().unwrap();
        let folder = folder_with_mode(tmp.path(), mode);
        let before = as_found(&folder);

        let made = make(&folder, me());

        assert_eq!(made.err(), causes, "{mode:o}");
        assert_eq!(as_found(&folder), before, "{mode:o}");
    }
}

#[skuld::test]
fn a_link_that_has_taken_the_name_is_refused_and_not_followed() {
    for target_is_there in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("elsewhere");
        if target_is_there {
            fs::create_dir(&target).unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let folder = tmp.path().join("PrivilegedHelperTools");
        std::os::unix::fs::symlink(&target, &folder).unwrap();
        let before = target_is_there.then(|| as_found(&target));

        let made = make(&folder, me());

        assert_eq!(made.err(), Some(vec![Cause::Link]), "{target_is_there}");
        assert_eq!(target.exists().then(|| as_found(&target)), before, "{target_is_there}");
    }
}

/// Names the `Library` that the second process of the test below writes in.
const UMASK_0_LIBRARY: &str = "HOLE_BRIDGE_TEST_UMASK_0_LIBRARY";

/// The umask is the whole process's, so the write is made by a second process, which runs this test under umask 0.
#[skuld::test]
fn each_folder_made_is_its_owners_alone_whatever_the_umask() {
    if let Some(library) = std::env::var_os(UMASK_0_LIBRARY) {
        let library = Path::new(&library);
        write_in(&library.join("PrivilegedHelperTools")).unwrap();
        // As the folder is made, before it is given its owner and mode.
        let new = library.join("new");
        make_new(&new).unwrap();
        assert_eq!(fs::metadata(&new).unwrap().mode() & 0o7777, 0o755);
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let library = tmp.path().join("Library");
    let exe = std::env::current_exe().unwrap();

    run(
        "/bin/sh",
        &[
            "-c".as_ref(),
            r#"umask 0; HOLE_BRIDGE_TEST_UMASK_0_LIBRARY="$1" exec "$0" --exact "$2""#.as_ref(),
            exe.as_os_str(),
            library.as_os_str(),
            "each_folder_made_is_its_owners_alone_whatever_the_umask".as_ref(),
        ],
    );

    for folder in [library.join("PrivilegedHelperTools"), library] {
        let meta = fs::metadata(&folder).unwrap();
        assert_eq!(
            (meta.mode() & 0o7777, meta.uid(), meta.gid()),
            (0o755, me().0, me().1),
            "{folder:?}"
        );
    }
}

#[skuld::test]
fn nothing_higher_than_the_folder_above_is_checked() {
    let tmp = tempfile::tempdir().unwrap();
    let top = tmp.path().join("top");
    fs::create_dir(&top).unwrap();
    fs::set_permissions(&top, fs::Permissions::from_mode(0o777)).unwrap();
    let folder = folder_with_mode(&library_with_mode(&top, 0o755), 0o755);

    write_in(&folder).unwrap();

    assert_eq!(names(&folder), [NAME]);
}

/// The commands are run as they are given, without the `sudo`: after them the folders are written in.
#[skuld::test]
fn every_cause_of_every_folder_is_reported_at_once_and_the_commands_given_fix_them() {
    let tmp = tempfile::tempdir().unwrap();
    let helpers = folder_with_mode(tmp.path(), 0o777);
    add_to_access_list(&helpers, "everyone allow add_file,delete_child");
    let daemons = tmp.path().join("Launch Daemons");
    fs::create_dir(&daemons).unwrap();
    add_to_access_list(&daemons, "everyone allow add_file");
    let open = || OwnedFile::open([&helpers.join(NAME), &daemons.join(NAME)], me());

    let refusal = refused(open());

    let causes: Vec<_> = refusal.folders.iter().map(|folder| folder.causes.clone()).collect();
    assert_eq!(
        causes,
        [
            vec![Cause::Mode { mode: 0o777 }, Cause::AccessList],
            vec![Cause::AccessList]
        ]
    );
    let instructions = refusal.instructions();
    let commands: Vec<_> = instructions
        .lines()
        .filter_map(|line| line.strip_prefix("sudo "))
        .collect();
    assert_eq!(commands.len(), 3, "{instructions}");
    for command in commands {
        run("/bin/sh", &["-c".as_ref(), command.as_ref()]);
    }
    for file in open().unwrap() {
        file.write(b"helper", 0o755).unwrap();
    }
    assert_eq!(fs::read(daemons.join(NAME)).unwrap(), b"helper");
}

/// The write goes to the folder that was checked, not to whatever is at its path by then.
#[skuld::test]
fn a_folder_swapped_after_the_check_is_not_written_in() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = folder_with_mode(tmp.path(), 0o755);
    let [file] = OwnedFile::open([&folder.join(NAME)], me()).unwrap();
    let checked = tmp.path().join("checked");
    fs::rename(&folder, &checked).unwrap();
    fs::create_dir(&folder).unwrap();

    file.write(b"helper", 0o755).unwrap();

    assert_eq!(names(&checked), [NAME]);
    assert!(names(&folder).is_empty());
}

#[skuld::test]
fn a_folder_only_its_owner_may_write_is_written_in() {
    for mode in [0o755, 0o700, 0o1755] {
        let tmp = tempfile::tempdir().unwrap();
        let folder = folder_with_mode(tmp.path(), mode);

        write_in(&folder).unwrap();

        assert_eq!(fs::read(folder.join(NAME)).unwrap(), b"helper", "{mode:o}");
    }
}

#[skuld::test]
fn a_missing_folder_is_made_for_its_owner_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = tmp.path().join("PrivilegedHelperTools");

    write_in(&folder).unwrap();

    assert_eq!(fs::metadata(&folder).unwrap().mode() & 0o7777, 0o755);
    assert_eq!(fs::read(folder.join(NAME)).unwrap(), b"helper");
}

#[skuld::test]
fn a_write_removes_what_an_earlier_write_cut_short_left() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = folder_with_mode(tmp.path(), 0o755);
    fs::write(folder.join(LEFT_TEMP), b"half a helper").unwrap();
    fs::write(folder.join("unrelated"), b"not ours").unwrap();

    write_in(&folder).unwrap();

    assert_eq!(names(&folder), [NAME, "unrelated"]);
}

#[skuld::test]
fn a_removal_takes_the_file_and_what_a_write_cut_short_left() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = folder_with_mode(tmp.path(), 0o755);
    let path = folder.join(NAME);
    for left in [NAME, LEFT_TEMP, "unrelated"] {
        fs::write(folder.join(left), b"x").unwrap();
    }

    remove_owned_file(&path).unwrap();

    assert_eq!(names(&folder), ["unrelated"]);
}

/// A folder the write refuses is no reason to leave what is in it.
#[skuld::test]
fn a_removal_is_not_stopped_by_who_owns_or_can_change_the_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let open_to_all = folder_with_mode(tmp.path(), 0o777);
    add_to_access_list(&open_to_all, "everyone allow add_file,delete_child");
    fs::write(open_to_all.join(NAME), b"x").unwrap();
    // Root's folder, where anyone may make and remove their own file.
    assert_eq!(fs::metadata("/private/tmp").unwrap().uid(), 0);
    let (_, in_roots_folder) = tempfile::NamedTempFile::new_in("/private/tmp").unwrap().keep().unwrap();

    for path in [open_to_all.join(NAME), in_roots_folder] {
        assert!(owned_file_present(&path), "{path:?}");
        remove_owned_file(&path).unwrap();
        assert!(!owned_file_present(&path), "{path:?}");
    }
}

/// The caller is returned one of the two failures, so the other is logged. Neither the file nor the temp file can be
/// removed from a folder with the immutable flag, not even by root.
#[skuld::test]
fn a_removal_that_fails_twice_logs_the_second_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = folder_with_mode(tmp.path(), 0o755);
    fs::write(folder.join(NAME), b"helper").unwrap();
    fs::write(folder.join(LEFT_TEMP), b"half").unwrap();
    let flag = |flag: &str| run("/usr/bin/chflags", &[flag.as_ref(), folder.as_os_str()]);

    flag("uchg");
    let mut removed = None;
    let log = garter::tracing_test::captured_at(tracing::Level::WARN, || {
        removed = Some(remove_owned_file(&folder.join(NAME)));
    });
    // Before any assertion, so the folder can be cleaned up.
    flag("nouchg");

    removed.unwrap().expect_err("nothing could be removed");
    assert!(log.contains("the temp files could not be removed either"), "{log}");
}

#[skuld::test]
fn a_removal_does_not_follow_a_link_in_place_of_the_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let link = util::dir::testing::state_dir_linked_to_a_system_folder(tmp.path());

    let err = remove_owned_file(&link.join(NAME)).unwrap_err();

    assert!(util::dir::Refusal::from_error(&err).is_some(), "{err:?}");
}

#[skuld::test]
fn the_file_or_a_temp_it_left_is_present_and_nothing_else_is() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = folder_with_mode(tmp.path(), 0o755);
    let path = folder.join(NAME);

    assert!(!owned_file_present(&tmp.path().join("absent").join(NAME)));
    fs::write(folder.join("unrelated"), b"x").unwrap();
    assert!(!owned_file_present(&path));
    for left in [NAME, LEFT_TEMP] {
        fs::write(folder.join(left), b"x").unwrap();
        assert!(owned_file_present(&path), "{left}");
        fs::remove_file(folder.join(left)).unwrap();
    }
    std::os::unix::fs::symlink(tmp.path().join("nowhere"), &path).unwrap();
    assert!(owned_file_present(&path), "a dangling link");
}

/// `/var` is a link of the system's. Only a link at the name of the folder looked at is a cause.
#[skuld::test]
fn the_systems_own_folder_for_daemons_passes_as_macos_has_it() {
    assert!(fs::symlink_metadata("/var").unwrap().is_symlink());

    match judge(Path::new("/var/db"), 0) {
        Judged::Passed(_) => {}
        Judged::Missing => panic!("missing"),
        Judged::Refused(causes) => panic!("{causes:?}"),
    }
}
