use std::fs;
use std::io;
use std::path::Path;

use super::*;
use crate::dir::testing::plant_link;

fn flags_of(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().st_flags()
}

/// A folder with the file `frozen`, which cannot be changed.
fn with_a_frozen_file() -> (tempfile::TempDir, File) {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("frozen");
    fs::write(&path, "x").unwrap();
    set(&File::open(&path).unwrap(), libc::UF_IMMUTABLE).unwrap();
    let dir = File::open(tmp.path()).unwrap();
    (tmp, dir)
}

#[skuld::test]
fn the_flags_are_off_while_the_work_runs_and_back_whatever_became_of_it() {
    let (tmp, dir) = with_a_frozen_file();
    let path = tmp.path().join("frozen");
    for fails in [false, true] {
        let done = while_clear(&dir, OsStr::new("frozen"), || {
            assert_eq!(flags_of(&path), 0);
            match fails {
                true => Err(io::Error::other("the work")),
                false => Ok(()),
            }
        });
        assert_eq!(done.err().map(|e| e.to_string()), fails.then(|| "the work".to_owned()));
        assert_eq!(flags_of(&path), libc::UF_IMMUTABLE);
    }
    clear_of(&dir, OsStr::new("frozen")).unwrap();
}

#[skuld::test]
fn only_nothing_and_a_socket_pass_for_what_has_no_flags() {
    let (tmp, dir) = with_a_frozen_file();
    clear_of(&dir, OsStr::new("frozen")).unwrap();
    let _socket = std::os::unix::net::UnixListener::bind(tmp.path().join("socket")).unwrap();
    plant_link(Path::new("nowhere"), &tmp.path().join("link"));

    for name in ["not there", "socket", "link"] {
        assert!(clear_of(&dir, OsStr::new(name)).unwrap(), "{name}");
    }
    let too_long = "n".repeat(300);
    let error = clear_of(&dir, OsStr::new(&too_long)).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENAMETOOLONG));
}
