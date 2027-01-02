use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SHARING_VIOLATION};

use super::*;

/// The id of `file` while it is missing, then the one the system gives it once it is there.
fn before_and_after(file: &Path) -> (AppId, AppId) {
    assert_eq!(
        AppId::of_present(file),
        Err(ERROR_FILE_NOT_FOUND.0),
        "HARNESS: it is missing"
    );
    let before = AppId::of(file)
        .expect("a missing file is no failure")
        .expect("its folder is there");
    std::fs::write(file, b"").unwrap();
    (before, AppId::of_present(file).expect("the system's id"))
}

#[skuld::test]
fn a_program_that_is_not_there_yet_has_the_id_that_the_system_gives_it_later() {
    let dir = tempfile::tempdir().unwrap();
    for (folder, name) in [
        ("galoshes", "ex-ray"),
        ("With Space", "Hole.EXE"),
        ("ÄÖ Программы ΣΑΣ", "İıſ ǅ Ⅷ Ａ ẞ Ω.exe"),
        ("\u{10400}", "\u{1E921}.exe"),
    ] {
        let folder = dir.path().join(folder);
        std::fs::create_dir(&folder).unwrap();
        let (before, after) = before_and_after(&folder.join(name));
        let text = |id: &AppId| String::from_utf16_lossy(&id.0);
        assert_eq!(before, after, "{} / {}", text(&before), text(&after));
    }
}

/// A virus scanner can hold a plugin that this connect does not use.
#[skuld::test]
fn a_program_that_the_system_cannot_identify_is_named_from_its_folder() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("galoshes.exe");
    std::fs::write(&file, b"").unwrap();
    let id = AppId::of_present(&file).expect("the system's id");
    let of_held = AppId::of_with(&file, |_| Err(ERROR_SHARING_VIOLATION.0)).unwrap();
    assert_eq!(of_held, Some(id));
}

/// The plugins beside the bridge are named by canonical paths.
#[skuld::test]
fn a_canonical_path_has_the_same_id_as_the_plain_one() {
    let dir = tempfile::tempdir().unwrap();
    let canonical = std::fs::canonicalize(dir.path()).unwrap();
    assert!(
        canonical.to_str().unwrap().starts_with(r"\\?\"),
        "HARNESS: {canonical:?}"
    );
    let (before, after) = before_and_after(&canonical.join("ex-ray.exe"));
    assert_eq!(before, after);
    assert_eq!(AppId::of_present(&dir.path().join("ex-ray.exe")), Ok(after));
}

#[skuld::test]
fn the_blob_of_an_id_holds_its_nul() {
    let id = AppId(vec![u16::from(b'a'), 0]);
    let blob = id.blob();
    // SAFETY: the blob points into `id`, which is live.
    let bytes = unsafe { std::slice::from_raw_parts(blob.data, blob.size as usize) };
    assert_eq!(bytes, [b'a', 0, 0, 0]);
}

/// A plugin that cannot be named must not stop a connect that needs no plugin, and a filter that names no program would
/// match every one.
#[skuld::test]
fn a_program_that_cannot_be_named_is_left_out_and_a_list_of_none_is_no_list() {
    let dir = tempfile::tempdir().unwrap();
    let gone = dir.path().join("gone").join("ex-ray.exe");
    let in_a_file = dir.path().join("file").join("ex-ray.exe");
    std::fs::write(dir.path().join("file"), b"").unwrap();
    assert!(AppId::of(&in_a_file).is_err(), "HARNESS: its folder cannot be opened");
    let present = std::env::current_exe().unwrap();
    let ids = |files: &[&PathBuf]| {
        let files = files.iter().map(|&file| file.clone()).collect();
        ProgramIds::of(&OwnPrograms::of_files(files))
    };
    assert_eq!(
        ids(&[&gone, &in_a_file, &present]),
        Some(ProgramIds(vec![AppId::of_present(&present).unwrap()]))
    );
    assert_eq!(ids(&[&gone, &in_a_file]), None);
    assert_eq!(ids(&[]), None);
}
