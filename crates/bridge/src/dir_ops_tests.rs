use super::*;
use crate::test_support::macos_files::me;
use std::fs;

const NAME: &str = "com.hole.bridge";
/// What a write of [`NAME`] cut short leaves.
const LEFT_TEMP: &str = ".com.hole.bridge.4242.0.tmp";

fn folder_with_mode(root: &Path, mode: u32) -> PathBuf {
    let folder = root.join("PrivilegedHelperTools");
    fs::create_dir(&folder).unwrap();
    fs::set_permissions(&folder, fs::Permissions::from_mode(mode)).unwrap();
    folder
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

        let err = write_owned_file(&folder.join(NAME), b"helper", 0o755, me()).unwrap_err();

        let open = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<OpenFolder>())
            .unwrap_or_else(|| panic!("{mode:o}: not an OpenFolder: {err:?}"));
        assert_eq!((open.folder.as_path(), open.mode), (folder.as_path(), mode), "{mode:o}");
        assert!(names(&folder).is_empty(), "{mode:o}: {:?}", names(&folder));
    }
}

#[skuld::test]
fn a_folder_only_its_owner_may_write_is_written_in() {
    for mode in [0o755, 0o700, 0o1755] {
        let tmp = tempfile::tempdir().unwrap();
        let folder = folder_with_mode(tmp.path(), mode);

        write_owned_file(&folder.join(NAME), b"helper", 0o755, me()).unwrap();

        assert_eq!(fs::read(folder.join(NAME)).unwrap(), b"helper", "{mode:o}");
    }
}

#[skuld::test]
fn a_missing_folder_is_made_for_its_owner_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = tmp.path().join("PrivilegedHelperTools");

    write_owned_file(&folder.join(NAME), b"helper", 0o755, me()).unwrap();

    assert_eq!(fs::metadata(&folder).unwrap().mode() & 0o7777, 0o755);
    assert_eq!(fs::read(folder.join(NAME)).unwrap(), b"helper");
}

#[skuld::test]
fn a_write_removes_what_an_earlier_write_cut_short_left() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = folder_with_mode(tmp.path(), 0o755);
    fs::write(folder.join(LEFT_TEMP), b"half a helper").unwrap();
    fs::write(folder.join("unrelated"), b"not ours").unwrap();

    write_owned_file(&folder.join(NAME), b"helper", 0o755, me()).unwrap();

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

    remove_owned_file(&path, me()).unwrap();

    assert_eq!(names(&folder), ["unrelated"]);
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
