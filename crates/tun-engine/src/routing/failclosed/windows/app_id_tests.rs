use std::os::windows::ffi::{OsStrExt, OsStringExt};

use windows::Win32::Storage::FileSystem::GetShortPathNameW;

use super::*;

/// `dir` by its long names, which a test's own folder need not have.
fn long(dir: &Path) -> PathBuf {
    let canonical = std::fs::canonicalize(dir).unwrap();
    canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap().into()
}

/// `dir` by its short names.
fn short(dir: &Path) -> PathBuf {
    let path: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    let mut name = vec![0; path.len()];
    // SAFETY: `path` ends in NUL, and the slice is live and carries its own length.
    let length = unsafe { GetShortPathNameW(PCWSTR(path.as_ptr()), Some(&mut name)) } as usize;
    assert!((1..name.len()).contains(&length), "HARNESS: no short path of {dir:?}");
    std::ffi::OsString::from_wide(&name[..length]).into()
}

/// What the system names `file`, by the names that its path has.
#[allow(clippy::disallowed_methods)] // it only asks for an id
fn system_id(file: &Path) -> AppId {
    let path: Vec<u16> = file.as_os_str().encode_wide().chain([0]).collect();
    let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
    // SAFETY: `path` ends in NUL and lives through the call, and `blob` is a live local.
    let code = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(path.as_ptr()), &mut blob) };
    assert_eq!(code, ERROR_SUCCESS.0, "HARNESS: the system's id of {file:?}");
    // SAFETY: the call succeeded, so `blob` points at `size` bytes. They are copied before they are freed.
    unsafe {
        let bytes = std::slice::from_raw_parts((*blob).data, (*blob).size as usize);
        let (units, _) = bytes.as_chunks::<2>();
        let id = units.iter().map(|unit| u16::from_le_bytes(*unit)).collect();
        let mut blob = blob.cast();
        FwpmFreeMemory0(&mut blob);
        AppId(id)
    }
}

fn id_of(file: &Path) -> AppId {
    AppId::of(file).expect("no failure").expect("its folder is there")
}

#[skuld::test]
fn a_program_has_the_systems_id_before_it_is_there_and_after() {
    let dir = tempfile::tempdir().unwrap();
    for (folder, name) in [
        ("galoshes", "ex-ray"),
        ("With Space", "Hole.EXE"),
        ("ÄÖ Программы ΣΑΣ", "İıſ ǅ Ⅷ Ａ ẞ Ω.exe"),
        ("\u{10400}", "\u{1E921}.exe"),
    ] {
        let folder = long(dir.path()).join(folder);
        std::fs::create_dir(&folder).unwrap();
        let file = folder.join(name);
        let before = id_of(&file);
        std::fs::write(&file, b"").unwrap();
        let system = system_id(&file);
        let text = |id: &AppId| String::from_utf16_lossy(&id.0);
        assert_eq!(before, system, "{} / {}", text(&before), text(&system));
        assert_eq!(id_of(&file), system);
    }
}

/// The firewall knows a program by its long path, however it was started. The plugins beside the bridge are named by
/// canonical paths, and a bridge by the path it was started with.
#[skuld::test]
fn every_path_to_a_program_gives_the_id_of_its_long_path() {
    let dir = tempfile::tempdir().unwrap();
    let folder = long(dir.path()).join("a long folder name");
    std::fs::create_dir(&folder).unwrap();
    let short = short(&folder);
    assert_ne!(
        short, folder,
        "HARNESS: the volume of the temporary folder has no short names"
    );
    let present = folder.join("present.exe");
    std::fs::write(&present, b"").unwrap();
    let id = system_id(&present);
    for path in [short, std::fs::canonicalize(&folder).unwrap()] {
        assert_eq!(id_of(&path.join("present.exe")), id, "{path:?}");
        assert_eq!(
            id_of(&path.join("missing.exe")),
            id_of(&folder.join("missing.exe")),
            "{path:?}"
        );
    }
}

/// The path of a volume's root ends in a separator, and that of any other folder does not.
#[skuld::test]
fn a_program_at_the_root_of_a_volume_has_one_separator_before_its_name() {
    let dir = tempfile::tempdir().unwrap();
    let dir = long(dir.path());
    let root = dir.ancestors().last().unwrap();
    let text = |id: &AppId| String::from_utf16(&id.0).unwrap();
    let in_the_folder = text(&id_of(&dir.join("program.exe")));
    let below_the_root = dir.strip_prefix(root).unwrap().join("program.exe");
    let volume = in_the_folder
        .strip_suffix(&format!(
            "\\{}\0",
            below_the_root.to_str().unwrap().to_ascii_lowercase()
        ))
        .expect("the id ends in the path below the volume");

    assert_eq!(
        text(&id_of(&root.join("no-such-program.exe"))),
        format!("{volume}\\no-such-program.exe\0")
    );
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
        Some(ProgramIds(vec![id_of(&present)]))
    );
    assert_eq!(ids(&[&gone, &in_a_file]), None);
    assert_eq!(ids(&[]), None);
}
