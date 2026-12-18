use super::*;
use crate::test_support::macos_files::{add_to_access_list, me, run, USER};
use crate::unsafe_folders::Cause;
use std::fs;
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
    let [file] = OwnedFile::open([&folder.join(NAME)], &[], me())?;
    file.write(b"helper", 0o755)
}

fn refused<T>(result: io::Result<T>) -> UnsafeFolders {
    let err = result.err().expect("the folder is refused");
    util::error::find::<UnsafeFolders>(&err)
        .unwrap_or_else(|| panic!("not an UnsafeFolders: {err:?}"))
        .clone()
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
        assert_eq!(refusal, UnsafeFolders(vec![expected]), "{mode:o}");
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

    let refusal = refused(OwnedFile::open([&folder.join(NAME)], &[], (uid + 1, me().1)));

    assert_eq!(refusal.0[0].causes, [Cause::Owner { uid }]);
}

/// Opens [`NAME`] in a sound folder under `root`, with `own` as Hole's own folder at mode 0700.
fn open_with_own(root: &Path, own: &Path) -> io::Result<[OwnedFile; 1]> {
    let system = folder_with_mode(root, 0o755);
    OwnedFile::open([&system.join(NAME)], &[(own.to_path_buf(), 0o700)], me())
}

#[skuld::test]
fn holes_own_folder_that_others_can_change_is_refused_and_left_as_it_is() {
    let tmp = tempfile::tempdir().unwrap();
    let own = tmp.path().join("state");
    fs::create_dir(&own).unwrap();
    fs::set_permissions(&own, fs::Permissions::from_mode(0o777)).unwrap();
    add_to_access_list(&own, "everyone allow add_file,delete_child");

    let refusal = refused(open_with_own(tmp.path(), &own));

    let expected = UnsafeFolder {
        path: own.clone(),
        causes: vec![Cause::Mode { mode: 0o777 }, Cause::AccessList],
    };
    assert_eq!(refusal, UnsafeFolders(vec![expected]));
    assert_eq!(fs::metadata(&own).unwrap().mode() & 0o7777, 0o777);
}

#[skuld::test]
fn holes_own_folder_gets_its_mode_and_is_made_if_missing() {
    for before in [None, Some(0o755)] {
        let tmp = tempfile::tempdir().unwrap();
        let own = tmp.path().join("state");
        if let Some(mode) = before {
            fs::create_dir(&own).unwrap();
            fs::set_permissions(&own, fs::Permissions::from_mode(mode)).unwrap();
        }

        open_with_own(tmp.path(), &own).unwrap();

        assert_eq!(fs::metadata(&own).unwrap().mode() & 0o7777, 0o700, "{before:?}");
    }
}

#[skuld::test]
fn under_a_refused_folder_nothing_is_made_and_only_a_folder_is_reported() {
    let unsafe_folder = |path: &Path| {
        fs::create_dir(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o777)).unwrap();
        UnsafeFolder {
            path: path.to_path_buf(),
            causes: vec![Cause::Mode { mode: 0o777 }],
        }
    };
    for child_is in ["missing", "a file", "a folder"] {
        let tmp = tempfile::tempdir().unwrap();
        let system = folder_with_mode(tmp.path(), 0o755);
        let parent = tmp.path().join("hole");
        let child = parent.join("state");
        let mut expected = vec![unsafe_folder(&parent)];
        match child_is {
            "a file" => fs::write(&child, "not a folder").unwrap(),
            "a folder" => expected.push(unsafe_folder(&child)),
            _ => {}
        }

        let own = [(parent, 0o755), (child.clone(), 0o700)];
        let refusal = refused(OwnedFile::open([&system.join(NAME)], &own, me()));

        assert_eq!(refusal, UnsafeFolders(expected), "{child_is}");
        assert_eq!(child.exists(), child_is != "missing", "{child_is}");
    }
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
    let open = || OwnedFile::open([&helpers.join(NAME), &daemons.join(NAME)], &[], me());

    let refusal = refused(open());

    let causes: Vec<_> = refusal.0.iter().map(|folder| folder.causes.clone()).collect();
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
    let [file] = OwnedFile::open([&folder.join(NAME)], &[], me()).unwrap();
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
