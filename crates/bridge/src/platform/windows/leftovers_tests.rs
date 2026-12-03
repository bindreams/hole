use std::ffi::{OsStr, OsString};
use std::io;

use util::dir::{EntryKind, ReadDir};

use super::{leftovers_among, leftovers_in, LeftoverFailure};

fn file(_: &OsStr) -> io::Result<Option<EntryKind>> {
    Ok(Some(EntryKind::File))
}

#[skuld::test]
fn a_leftover_is_a_file_named_by_the_image_s_name_and_the_infix_ignoring_case() {
    let table = [
        ("hole.exe.old-0.7.1", true),
        ("HOLE.EXE.OLD-0.6.0", true),
        ("hole.exe.old-", true),
        ("hole.exe", false),
        ("hole.exe.old", false),
        ("hole.exe.older-0.7.1", false),
        ("HOLE~1.EXE.old-0.7.1", false),
        ("xhole.exe.old-0.7.1", false),
        ("galoshes.exe.old-0.7.1", false),
        ("hole.ex", false),
    ];
    for (name, leftover) in table {
        let got = leftovers_among(OsStr::new("hole.exe"), [OsString::from(name)], file);
        assert_eq!(got.names == [name], leftover, "{name:?}");
        assert!(got.failures.is_empty(), "{name:?}: {:?}", got.failures);
    }
}

/// A folder entry that cannot be read is carried as a failure: the leftovers after it are still found.
#[skuld::test]
fn an_unreadable_entry_does_not_hide_the_leftovers_after_it() {
    let names = ["hole.exe.old-0.6.0", "hole.exe.old-unreadable", "HOLE.EXE.OLD-0.7.1"].map(OsString::from);

    let got = leftovers_among(OsStr::new("hole.exe"), names, |name| {
        match name == "hole.exe.old-unreadable" {
            true => Err(io::Error::from_raw_os_error(5)),
            false => file(name),
        }
    });

    assert_eq!(got.names, ["hole.exe.old-0.6.0", "HOLE.EXE.OLD-0.7.1"]);
    assert!(
        matches!(got.failures[..], [LeftoverFailure::Entry { ref file, ref error }]
            if file == "hole.exe.old-unreadable" && error.raw_os_error() == Some(5)),
        "{:?}",
        got.failures
    );
}

/// Only a regular file is a leftover: a folder or a link named like one is skipped, and is no failure.
#[skuld::test]
fn a_folder_or_a_link_named_like_a_leftover_is_none() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("parked.exe"), b"image").unwrap();
    std::fs::write(dir.path().join("parked.exe.old-0.0.1"), b"leftover").unwrap();
    std::fs::create_dir(dir.path().join("parked.exe.old-folder")).unwrap();
    std::os::windows::fs::symlink_file(
        dir.path().join("parked.exe.old-0.0.1"),
        dir.path().join("parked.exe.old-link"),
    )
    .unwrap();

    let got = leftovers_in(&ReadDir::open(dir.path()).unwrap(), OsStr::new("parked.exe"));

    assert_eq!(got.names, ["parked.exe.old-0.0.1"]);
    assert!(got.failures.is_empty(), "{:?}", got.failures);
}
