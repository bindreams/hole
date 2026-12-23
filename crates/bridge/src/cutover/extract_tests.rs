use super::*;

use util::dir::Refusal;

#[cfg(target_os = "windows")]
#[skuld::test]
fn extract_into_unzips_and_wipes_leftover_staging() {
    let dir = tempfile::tempdir().unwrap();
    let install_dir = dir.path();
    let zip = install_dir.join("payload.zip");
    payload_archive::pack_zip(
        &[
            (write_tmp(&dir, "hole", b"HOLE"), "hole.exe".to_string()),
            (write_tmp(&dir, "exray", b"EXRAY"), "ex-ray.exe".to_string()),
        ],
        &zip,
    )
    .unwrap();

    // A poisoned leftover staging dir from a prior attempt must be wiped.
    let staging = install_dir.join(".update-staging");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::write(staging.join("stale.txt"), b"old").unwrap();

    let images = extract_into(install_dir, &zip).unwrap();
    assert_eq!(images.staging_dir, staging);
    assert!(!staging.join("stale.txt").exists(), "leftover staging must be wiped");
    assert!(find_staged_exe(&images.staging_dir).is_ok());
    assert!(find_staged(&images.staging_dir, "ex-ray.exe").is_ok());
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn an_archive_that_does_not_extract_leaves_no_staging_folder() {
    let dir = tempfile::tempdir().unwrap();
    let zip = dir.path().join("payload.zip");
    // Extracts, and then holds no hole.exe.
    payload_archive::pack_zip(&[(write_tmp(&dir, "other", b"OTHER"), "other.exe".to_string())], &zip).unwrap();

    extract_into(dir.path(), &zip).unwrap_err();

    assert!(!dir.path().join(".update-staging").exists());
}

#[cfg(target_os = "windows")]
fn write_tmp(dir: &tempfile::TempDir, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let p = dir.path().join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

// `reverify` is locked to the production minisign key, so a present-but-unsigned
// payload is correctly rejected (no production secret exists to forge a positive
// fixture here). The accept-on-valid path is proven against a test keypair in
// `hole_common::verify` (`verify_payload_offline_accepts_a_signed_matching_payload`).

const ASSET_NAME: &str = "hole-1.0.0-windows-amd64.msi";
const MANIFEST: &str =
    "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9  hole-1.0.0-windows-amd64.msi\n";
const MANIFEST_MINISIG: &str = "\
untrusted comment: signature from minisign secret key\n\
RUTXSaGccqReXWz2fRVbwUF7EDKUDrEVVhy1+ZHagqxXbUjrPRchUckCCnXfohVgUmLG+4ChwVsuqT+B7mEDsQVzzjkvfIpMsQ0=\n\
trusted comment: timestamp:1781791616\tfile:SHA256SUMS\thashed\n\
CXe1/4JyD0CUvZioxyOwNnRGBOioaiOGly0ng0V8g4lSWWbVK5nXQgmm0Brc5gJzCGui13REBwng4FvJNpz8Bg==\n";

#[skuld::test]
fn reverify_rejects_a_missing_payload() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("nope.msi");
    assert!(
        reverify(&missing, ASSET_NAME, MANIFEST, MANIFEST_MINISIG).is_err(),
        "missing payload must fail closed"
    );
}

#[skuld::test]
fn reverify_rejects_a_directory_payload() {
    let dir = tempfile::tempdir().unwrap();
    assert!(
        reverify(dir.path(), ASSET_NAME, MANIFEST, MANIFEST_MINISIG).is_err(),
        "a directory is not a payload file"
    );
}

#[skuld::test]
fn reverify_rejects_a_payload_not_signed_by_the_production_key() {
    // The test manifest is signed by a test keypair, not the production key, so
    // `reverify` (production-key-locked) must reject even a hash-matching payload.
    let dir = tempfile::tempdir().unwrap();
    let payload = dir.path().join(ASSET_NAME);
    std::fs::write(&payload, b"hello world").unwrap();
    assert!(
        reverify(&payload, ASSET_NAME, MANIFEST, MANIFEST_MINISIG).is_err(),
        "a payload not signed by the production key must fail closed"
    );
}

#[skuld::test]
fn stage_payload_copy_is_stable_against_source_mutation() {
    // The TOCTOU close: the bridge verifies and extracts ONLY the private copy,
    // never the caller-supplied path. Proving the copy is decoupled from the
    // source proves the verified bytes are the extracted bytes regardless of any
    // post-copy source mutation by a hole-group attacker.
    let src_dir = tempfile::tempdir().unwrap();
    let src = src_dir.path().join("payload.bin");
    std::fs::write(&src, b"good").unwrap();

    let private_dir = tempfile::tempdir().unwrap();
    let copy = stage_payload(&src, private_dir.path()).expect("stage must copy into the private dir");

    assert!(
        copy.starts_with(private_dir.path()),
        "the staged copy must live under the private dir, not the source dir"
    );

    std::fs::write(&src, b"EVIL").expect("overwrite source after staging");
    assert_eq!(
        std::fs::read(&copy).unwrap(),
        b"good",
        "the staged copy must be the verified bytes, immune to source mutation"
    );
}

#[skuld::test]
fn stage_payload_names_the_copy_itself() {
    // The uninstall deletes the copy by this name; the caller's file name is the caller's choice.
    let src_dir = tempfile::tempdir().unwrap();
    let src = src_dir.path().join("renamed download.bin");
    std::fs::write(&src, b"good").unwrap();

    let private_dir = tempfile::tempdir().unwrap();
    let copy = stage_payload(&src, private_dir.path()).unwrap();
    assert_eq!(copy, private_dir.path().join(PAYLOAD_FILE));
}

/// A `TEMP` that goes through a link to another account's folder (a junction to `D:\Temp`) still updates.
#[skuld::test]
fn stage_payload_follows_a_users_link_into_a_folder_of_the_system() {
    let tmp = tempfile::tempdir().unwrap();
    let scratch = util::dir::testing::SystemScratch::new();
    std::fs::write(scratch.path(), b"good").unwrap();
    let link = util::dir::testing::state_dir_linked_to_a_system_folder(tmp.path());
    let private_dir = tempfile::tempdir().unwrap();

    let staged = stage_payload(&link.join(scratch.name()), private_dir.path());

    std::fs::remove_file(scratch.path()).unwrap();
    assert_eq!(std::fs::read(staged.unwrap()).unwrap(), b"good");
}

/// The caller names the payload, so anything can be there. Only the bytes of a regular file are copied.
#[skuld::test]
fn stage_payload_refuses_a_folder_and_a_device() {
    let folder = tempfile::tempdir().unwrap();
    let device = Path::new(if cfg!(windows) { r"\\.\NUL" } else { "/dev/zero" });
    for source in [folder.path(), device] {
        let private_dir = tempfile::tempdir().unwrap();

        stage_payload(source, private_dir.path()).unwrap_err();

        assert!(!private_dir.path().join(PAYLOAD_FILE).exists(), "{source:?}");
    }
}

/// `Metadata::is_file` is true of a pipe. This one's server writes and closes, so a copy of it would end.
#[cfg(windows)]
#[skuld::test]
fn stage_payload_refuses_a_named_pipe() {
    use tokio::io::AsyncWriteExt;

    let name = format!(r"\\.\pipe\hole-extract-test-{}", std::process::id());
    let rt = tokio::runtime::Runtime::new().unwrap();
    let _entered = rt.enter();
    let mut server = tokio::net::windows::named_pipe::ServerOptions::new()
        .first_pipe_instance(true)
        .create(&name)
        .unwrap();
    rt.spawn(async move {
        server.connect().await.unwrap();
        // Fails if the client has already gone.
        let _ = server.write_all(b"payload").await;
    });
    let private_dir = tempfile::tempdir().unwrap();

    let err = stage_payload(Path::new(&name), private_dir.path()).unwrap_err();

    assert_eq!(Refusal::from_error(&err), Some(&Refusal::NotRegular), "{err}");
    assert!(!private_dir.path().join(PAYLOAD_FILE).exists());
}

/// Opening a FIFO to read waits for a writer. The first call has one and the second does not, and both return.
#[cfg(unix)]
#[skuld::test]
fn stage_payload_refuses_a_fifo_and_does_not_wait_for_it() {
    use std::os::unix::ffi::OsStrExt;

    let src_dir = tempfile::tempdir().unwrap();
    let fifo = src_dir.path().join("payload.bin");
    let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c_path` is a valid C string.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
    let private_dir = tempfile::tempdir().unwrap();

    // Open for both ends, which waits for nobody.
    let writer = std::fs::OpenOptions::new().read(true).write(true).open(&fifo).unwrap();
    let err = stage_payload(&fifo, private_dir.path()).unwrap_err();
    assert_eq!(Refusal::from_error(&err), Some(&Refusal::NotRegular), "{err}");

    drop(writer);
    let err = stage_payload(&fifo, private_dir.path()).unwrap_err();
    assert_eq!(Refusal::from_error(&err), Some(&Refusal::NotRegular), "{err}");
}

#[cfg(unix)]
#[skuld::test]
fn stage_payload_private_dir_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let src_dir = tempfile::tempdir().unwrap();
    let src = src_dir.path().join("payload.bin");
    std::fs::write(&src, b"good").unwrap();

    // A not-yet-existing private dir: stage_payload must create it 0700 so no
    // attacker can swap the copy between verify and extract.
    let base = tempfile::tempdir().unwrap();
    let private_dir = base.path().join("payload-private");
    stage_payload(&src, &private_dir).unwrap();

    let mode = std::fs::metadata(&private_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700, "the private staging dir must be owner-only");
}

#[cfg(target_os = "macos")]
fn write_app_targz(path: &std::path::Path) {
    let dir = tempfile::tempdir().unwrap();
    let app = dir.path().join("Hole.app");
    std::fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
    std::fs::write(app.join("Contents/MacOS/hole"), b"MACHO").unwrap();
    payload_archive::pack_targz(&app, path).unwrap();
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn extract_finds_app_and_stages_helper() {
    let dir = tempfile::tempdir().unwrap();
    let targz = dir.path().join("payload.tar.gz");
    write_app_targz(&targz);

    let images = imp_macos::extract(&targz, dir.path()).unwrap();
    assert!(images.app.ends_with("Hole.app"));
    assert!(images.helper.exists());
    assert_eq!(std::fs::read(&images.helper).unwrap(), b"MACHO");
}

// find_single_app's zero-AND-many error contract is unit-tested in
// payload-archive (find_single_app_errs_on_zero_and_on_many); here we prove
// imp_macos::extract SURFACES that error — a two-`.app` archive fails loud.
#[cfg(target_os = "macos")]
#[skuld::test]
fn extract_surfaces_the_app_count_error() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("root");
    std::fs::create_dir_all(src.join("A.app")).unwrap();
    std::fs::create_dir_all(src.join("B.app")).unwrap();
    let targz = dir.path().join("two.tar.gz");
    {
        let out = std::fs::File::create(&targz).unwrap();
        let enc = flate2::write::GzEncoder::new(out, flate2::Compression::default());
        let mut b = tar::Builder::new(enc);
        b.append_dir_all(".", &src).unwrap();
        b.into_inner().unwrap().finish().unwrap();
    }
    let err = imp_macos::extract(&targz, dir.path()).unwrap_err();
    assert!(err.to_string().contains("exactly one .app"), "got: {err}");
    assert!(!dir.path().join(".update-staging").exists());
}
