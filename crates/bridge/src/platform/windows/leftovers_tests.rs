use std::ffi::OsStr;
use std::path::Path;

use super::{leftovers_among, leftovers_beside, Entry, LeftoverFailure};

fn file(path: &Path) -> std::io::Result<Entry> {
    Ok(Entry {
        path: path.to_path_buf(),
        is_file: true,
    })
}

#[skuld::test]
fn a_leftover_is_a_file_named_by_the_image_s_name_and_the_infix_ignoring_case() {
    let dir = Path::new(r"C:\Program Files\hole\bin");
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
        let got = leftovers_among(OsStr::new("hole.exe"), [file(&dir.join(name))]);
        assert_eq!(got.paths == [dir.join(name)], leftover, "{name:?}");
        assert!(got.failures.is_empty(), "{name:?}: {:?}", got.failures);
    }
}

/// A folder entry that cannot be read is carried as a failure: the leftovers after it are still found.
#[skuld::test]
fn an_unreadable_entry_does_not_hide_the_leftovers_after_it() {
    let dir = Path::new(r"C:\Program Files\hole\bin");
    let entries = [
        file(&dir.join("hole.exe.old-0.6.0")),
        Err(std::io::Error::from_raw_os_error(5)),
        file(&dir.join("HOLE.EXE.OLD-0.7.1")),
    ];

    let got = leftovers_among(OsStr::new("hole.exe"), entries);

    assert_eq!(
        got.paths,
        [dir.join("hole.exe.old-0.6.0"), dir.join("HOLE.EXE.OLD-0.7.1")]
    );
    assert!(
        matches!(got.failures[..], [LeftoverFailure::Entry(ref error)] if error.raw_os_error() == Some(5)),
        "{:?}",
        got.failures
    );
}

/// Only a regular file is a leftover: a folder named like one is skipped, and is no failure.
#[skuld::test]
fn a_folder_named_like_a_leftover_is_none() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("parked.exe");
    std::fs::write(&image, b"image").unwrap();
    let leftover = dir.path().join("parked.exe.old-0.0.1");
    std::fs::write(&leftover, b"leftover").unwrap();
    std::fs::create_dir(dir.path().join("parked.exe.old-folder")).unwrap();

    let got = leftovers_beside(&image);

    assert_eq!(got.paths, [leftover]);
    assert!(got.failures.is_empty(), "{:?}", got.failures);
}
