use super::*;
use crate::cutover::failure::{UpdateApplyError, UpdateFailure};

/// Build a fake `.app` bundle under `parent` with the given name and
/// `CFBundleIdentifier`. Returns the bundle path.
fn make_bundle(parent: &std::path::Path, app_name: &str, bundle_id: &str) -> std::path::PathBuf {
    let app = parent.join(app_name);
    let contents = app.join("Contents");
    std::fs::create_dir_all(contents.join("MacOS")).unwrap();
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleName</key>
	<string>Hole</string>
	<key>CFBundleIdentifier</key>
	<string>{bundle_id}</string>
	<key>CFBundleVersion</key>
	<string>0.3.0</string>
</dict>
</plist>
"#
    );
    std::fs::write(contents.join("Info.plist"), plist).unwrap();
    std::fs::write(contents.join("MacOS").join("hole"), b"#!/bin/sh\n").unwrap();
    app
}

#[skuld::test]
fn resolve_app_dest_walks_up_from_the_inner_macho() {
    // The GUI's `current_exe` lands at `<.app>/Contents/MacOS/hole`; resolving
    // walks up three components to the bundle root.
    let exe = std::path::Path::new("/Applications/Hole.app/Contents/MacOS/hole");
    assert_eq!(
        resolve_app_dest_from_exe(exe),
        Some(std::path::PathBuf::from("/Applications/Hole.app"))
    );
}

#[skuld::test]
fn resolve_app_dest_rejects_a_non_bundle_layout() {
    // A binary not inside a `Contents/MacOS` of a `.app` has no bundle to derive.
    assert_eq!(
        resolve_app_dest_from_exe(std::path::Path::new("/usr/local/bin/hole")),
        None
    );
    assert_eq!(
        resolve_app_dest_from_exe(std::path::Path::new("/Applications/Hole.app/Contents/hole")),
        None,
        "missing the MacOS component"
    );
    assert_eq!(
        resolve_app_dest_from_exe(std::path::Path::new("/Applications/NotAnApp/Contents/MacOS/hole")),
        None,
        "the bundle root must end in .app"
    );
}

#[skuld::test]
fn validate_app_dest_accepts_a_genuine_hole_bundle() {
    let tmp = tempfile::tempdir().unwrap();
    let app = make_bundle(tmp.path(), "Hole.app", "com.hole.app");
    validate_app_dest(&app).expect("a genuine com.hole.app bundle must validate");
}

#[skuld::test]
fn validate_app_dest_follows_the_links_of_a_bundle() {
    let tmp = tempfile::tempdir().unwrap();
    let app = make_bundle(tmp.path(), "Hole.app", "com.hole.app");
    let plist = app.join("Contents").join("Info.plist");
    let elsewhere = tmp.path().join("elsewhere.plist");
    std::fs::copy(&plist, &elsewhere).unwrap();
    link_info_plist(&app, &elsewhere);

    validate_app_dest(&app).unwrap();
}

/// A valid binary `Info.plist` of 8 TiB, nearly all of it a hole that no object lies in. No machine can hold it.
#[skuld::test]
fn validate_app_dest_does_not_read_info_plist_whole() {
    use std::io::{Seek, SeekFrom, Write};

    const SIZE: u64 = 8 << 40;
    let tmp = tempfile::tempdir().unwrap();
    let app = make_bundle(tmp.path(), "Hole.app", "com.hole.app");
    let mut plist = std::fs::File::create(app.join("Contents").join("Info.plist")).unwrap();
    make_sparse(&plist);
    // Object 0 is a dictionary of one entry, whose key is object 1 and whose value is object 2.
    plist
        .write_all(b"bplist00\xD1\x01\x02\x5F\x10\x12CFBundleIdentifier\x5Ccom.hole.app")
        .unwrap();
    // At the end, the offsets of the three objects and the trailer.
    let offsets_at = SIZE - 35;
    plist.seek(SeekFrom::Start(offsets_at)).unwrap();
    plist.write_all(&[8, 11, 32]).unwrap();
    plist.write_all(&[0, 0, 0, 0, 0, 0, 1, 1]).unwrap();
    for word in [3, 0, offsets_at] {
        plist.write_all(&u64::to_be_bytes(word)).unwrap();
    }
    assert_eq!(plist.metadata().unwrap().len(), SIZE);

    validate_app_dest(&app).unwrap();
}

/// Lets `file` have holes, which take no space on the disk. A Unix file has them without asking.
fn make_sparse(file: &std::fs::File) {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::{Ioctl::FSCTL_SET_SPARSE, IO::DeviceIoControl};
        let handle = HANDLE(file.as_raw_handle());
        // SAFETY: the handle is open for the call, which takes no buffer and answers at once.
        unsafe { DeviceIoControl(handle, FSCTL_SET_SPARSE, None, 0, None, 0, None, None) }.unwrap();
    }
    #[cfg(unix)]
    let _ = file;
}

#[skuld::test]
fn validate_app_dest_rejects_a_non_app_extension() {
    let tmp = tempfile::tempdir().unwrap();
    // A genuine-looking bundle whose name does not end in `.app`.
    let bundle = make_bundle(tmp.path(), "Hole.bundle", "com.hole.app");
    validate_app_dest(&bundle).expect_err("the destination must be a `.app`");
}

/// The identity, not the path, is the trust anchor: swapping onto a foreign bundle would let a non-admin caller make
/// root destroy it.
#[skuld::test]
fn validate_app_dest_gives_one_answer_for_every_bundle_that_is_not_hole() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = |name: &str| {
        let folder = tmp.path().join(name);
        std::fs::create_dir(&folder).unwrap();
        folder
    };
    let answer = |dest: &Path| validate_app_dest(dest).expect_err("not Hole").to_string();
    let missing = answer(&tmp.path().join("Hole.app"));

    let foreign = make_bundle(&folder("foreign"), "Evil.app", "com.evil.app");
    assert_eq!(answer(&foreign), missing);

    let linked = make_bundle(&folder("linked"), "Hole.app", "com.hole.app");
    link_info_plist(&linked, &foreign.join("Contents").join("Info.plist"));
    assert_eq!(answer(&linked), missing);

    let unparsable = make_bundle(&folder("unparsable"), "Hole.app", "com.hole.app");
    std::fs::write(unparsable.join("Contents").join("Info.plist"), "not a plist").unwrap();
    assert_eq!(answer(&unparsable), missing);

    let without_plist = make_bundle(&folder("without-plist"), "Hole.app", "com.hole.app");
    std::fs::remove_file(without_plist.join("Contents").join("Info.plist")).unwrap();
    assert_eq!(answer(&without_plist), missing);
}

/// Every refusal is one line, and no path is in the log. What was found at the destination is a debug line alone.
#[skuld::test]
fn the_log_says_why_a_destination_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let unread = make_bundle(tmp.path(), "Hole.app", "com.hole.app");
    // A folder is not read.
    let plist = unread.join("Contents").join("Info.plist");
    std::fs::remove_file(&plist).unwrap();
    std::fs::create_dir(&plist).unwrap();
    let read_error = util::dir::open_regular(&plist).unwrap_err().to_string();
    let foreign = make_bundle(tmp.path(), "Evil.app", "com.evil.app");
    let misnamed = make_bundle(tmp.path(), "Hole.bundle", "com.hole.app");
    let translocated = Path::new("/private/var/folders/ab/cd/T/AppTranslocation/XYZ/d/Hole.app");

    for (dest, warning, found) in [
        (unread.as_path(), NOT_HOLE, Some(read_error.as_str())),
        (&foreign, NOT_HOLE, Some("com.evil.app")),
        (&misnamed, "the update's destination is not an app bundle", None),
        (translocated, "the update's destination is a translocated copy", None),
    ] {
        let at = |level| {
            garter::tracing_test::captured_at(level, || {
                let refused = validate_app_dest(dest).unwrap_err();
                let _answer = UpdateApplyError::from(UpdateFailure::Destination(refused));
            })
        };
        let (warned, log) = (at(tracing::Level::WARN), at(tracing::Level::DEBUG));

        assert!(
            warned.contains(warning) && warned.lines().count() == 1,
            "{dest:?}: {warned}"
        );
        if let Some(found) = found {
            assert!(!warned.contains(found), "{dest:?}: {warned}");
            assert!(log.contains(found), "{dest:?}: {log}");
        }
        let folder = tmp.path().file_name().unwrap().to_str().unwrap();
        assert!(!log.contains(folder) && !log.contains("AppTranslocation"), "{log}");
    }
}

/// Replaces the bundle's `Info.plist` with a link to `target`.
fn link_info_plist(app: &Path, target: &Path) {
    let plist = app.join("Contents").join("Info.plist");
    std::fs::remove_file(&plist).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, &plist).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(target, &plist).unwrap();
}

#[skuld::test]
fn validate_app_dest_rejects_a_translocation_path() {
    // App Translocation runs a quarantined copy from a randomized
    // `/private/var/folders/...` path; a swap target there is never the canonical
    // install and is a tell of a relocated/quarantined attacker copy.
    let dest = std::path::Path::new("/private/var/folders/ab/cd/T/AppTranslocation/XYZ/d/Hole.app");
    let err = validate_app_dest(dest).expect_err("a translocation path must be rejected");
    assert!(matches!(err, DestinationError::Translocated), "{err:?}");
}

/// The caller names the bundle, and the check runs on the request's own task: an `Info.plist` that is a FIFO must not
/// be waited for. The first call has a writer and the second does not, and both return.
#[cfg(unix)]
#[skuld::test]
fn validate_app_dest_refuses_an_info_plist_that_is_a_fifo() {
    use std::os::unix::ffi::OsStrExt;

    let tmp = tempfile::tempdir().unwrap();
    let contents = tmp.path().join("Hole.app").join("Contents");
    std::fs::create_dir_all(&contents).unwrap();
    let fifo = contents.join("Info.plist");
    let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c_path` is a valid C string.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);

    // Open for both ends, which waits for nobody.
    let writer = std::fs::OpenOptions::new().read(true).write(true).open(&fifo).unwrap();
    let err = validate_app_dest(&tmp.path().join("Hole.app")).unwrap_err();
    assert_eq!(err.to_string(), NOT_HOLE);

    drop(writer);
    let err = validate_app_dest(&tmp.path().join("Hole.app")).unwrap_err();
    assert_eq!(err.to_string(), NOT_HOLE);
}
