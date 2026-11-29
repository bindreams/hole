use std::ffi::{OsStr, OsString};
use std::path::Path;

use super::{ImageFileKind, ImageNames};

fn hole() -> ImageNames {
    ImageNames {
        long: OsString::from("hole.exe"),
        short: OsString::from("HOLE~1.EXE"),
        leftover_aliases: vec![OsString::from("HOLEEX~1.1"), OsString::from("HOLEEX~2.OLD")],
    }
}

#[skuld::test]
fn a_name_is_the_image_or_a_leftover_by_the_long_name_ignoring_case() {
    use ImageFileKind::{Image, Leftover};
    let table = [
        ("hole.exe", Some(Image)),
        ("HOLE.EXE", Some(Image)),
        ("HOLE~1.EXE", Some(Image)),
        ("hole~1.exe", Some(Image)),
        ("hole.exe.old-0.7.1", Some(Leftover)),
        ("HOLE.EXE.OLD-0.6.0", Some(Leftover)),
        ("hole.exe.old-", Some(Leftover)),
        ("HOLEEX~1.1", Some(Leftover)),
        ("holeex~2.old", Some(Leftover)),
        ("HOLEEX~3.OLD", None),
        // The alias names the image only: an update's rename gives a leftover the long name.
        ("HOLE~1.EXE.old-0.7.1", None),
        ("hole.exe.old", None),
        ("hole.exe.older-0.7.1", None),
        ("hole.ex", None),
        ("xhole.exe", None),
        ("hole.exe.exe", None),
        ("explorer.exe", None),
        ("", None),
    ];
    for (name, kind) in table {
        assert_eq!(hole().kind_of(OsStr::new(name)), kind, "{name:?}");
    }
}

/// A folder entry that cannot be read is skipped: the leftovers after it are still found.
#[skuld::test]
fn an_unreadable_entry_does_not_hide_the_leftovers_after_it() {
    let dir = Path::new(r"C:\Program Files\hole\bin");
    let entries = [
        Ok(dir.join("hole.exe.old-0.6.0")),
        Err(std::io::Error::from_raw_os_error(5)),
        Ok(dir.join("HOLE.EXE.OLD-0.7.1")),
        Ok(dir.join("hole.exe")),
        Ok(dir.join("galoshes.exe.old-0.7.1")),
    ];

    let got = hole().leftovers_among(entries);

    assert_eq!(got, [dir.join("hole.exe.old-0.6.0"), dir.join("HOLE.EXE.OLD-0.7.1")]);
}
