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
fn holes_own_folder_is_made_or_repaired() {
    for before in [None, Some(0o777), Some(0o755)] {
        let tmp = tempfile::tempdir().unwrap();
        let own = tmp.path().join("state");
        if let Some(mode) = before {
            fs::create_dir(&own).unwrap();
            fs::set_permissions(&own, fs::Permissions::from_mode(mode)).unwrap();
            add_to_access_list(&own, "everyone allow list");
            add_to_access_list(&own, "everyone allow add_file,delete_child");
        }

        open_with_own(tmp.path(), &own).unwrap();

        assert_eq!(fs::metadata(&own).unwrap().mode() & 0o7777, 0o700, "{before:?}");
        let folder = fs::File::open(&own).unwrap();
        assert!(!access_list::has_an_entry(&folder).unwrap(), "{before:?}");
    }
}

#[skuld::test]
fn while_a_system_folder_is_refused_holes_own_is_not_touched() {
    let tmp = tempfile::tempdir().unwrap();
    let system = folder_with_mode(tmp.path(), 0o777);
    let there = tmp.path().join("there");
    fs::create_dir(&there).unwrap();
    fs::set_permissions(&there, fs::Permissions::from_mode(0o777)).unwrap();
    let missing = tmp.path().join("missing");

    let own = [(there.clone(), 0o700), (missing.clone(), 0o700)];
    let refusal = refused(OwnedFile::open([&system.join(NAME)], &own, me()));

    assert_eq!(refusal.0.len(), 1);
    assert_eq!(refusal.0[0].path, system);
    assert_eq!(fs::metadata(&there).unwrap().mode() & 0o7777, 0o777);
    assert!(!missing.exists());
}

/// The target is not Hole's, whoever made the link.
#[skuld::test]
fn a_link_or_a_file_where_holes_own_folder_goes_is_refused_and_a_links_target_is_not_changed() {
    for is_link in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let own = tmp.path().join("state");
        let target = tmp.path().join("target");
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        if is_link {
            std::os::unix::fs::symlink(&target, &own).unwrap();
        } else {
            fs::write(&own, "not a folder").unwrap();
        }

        let refusal = refused(open_with_own(tmp.path(), &own));

        let expected = UnsafeFolder {
            path: own,
            causes: vec![Cause::NotAFolder],
        };
        assert_eq!(refusal, UnsafeFolders(vec![expected]));
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o7777, 0o755);
    }
}

/// Only root can give a folder away, so for anyone else the change of owner fails as it would if it were undone.
#[skuld::test]
fn a_repair_that_does_not_hold_says_what_is_left() {
    let tmp = tempfile::tempdir().unwrap();
    let (uid, gid) = me();
    let folder = Dir::open(tmp.path(), false, None).unwrap();

    let left = repair(&folder, tmp.path(), 0o700, (uid + 1, gid)).unwrap();

    let expected = if uid == 0 { vec![] } else { vec![Cause::Owner { uid }] };
    assert_eq!(left, expected);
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
