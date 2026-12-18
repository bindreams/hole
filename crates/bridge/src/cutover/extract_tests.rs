use super::*;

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
    let staged_helper = dir.path().join("PrivilegedHelperTools").join("com.hole.bridge.staged");

    let images = imp_macos::extract_to(&targz, dir.path(), &staged_helper, staged_helper::me()).unwrap();
    assert!(images.app.ends_with("Hole.app"));
    assert_eq!(images.helper, staged_helper);
    assert_eq!(std::fs::read(&images.helper).unwrap(), b"MACHO");
}

/// What the update stages for root to run: a new file, given to the owner with mode 0755, whatever the archive's
/// entry or an earlier stage left.
#[cfg(target_os = "macos")]
mod staged_helper {
    use std::ffi::CString;
    use std::fs;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    use super::imp_macos;

    const HELPER_BYTES: &[u8] = b"the next hole binary";

    pub(super) fn me() -> (u32, u32) {
        // SAFETY: geteuid and getegid take no arguments and cannot fail.
        unsafe { (libc::geteuid(), libc::getegid()) }
    }

    fn c_path(path: &Path) -> CString {
        CString::new(path.as_os_str().as_bytes()).unwrap()
    }

    /// Gives `path` the quarantine mark a download carries.
    fn quarantine(path: &Path) {
        let name = CString::new("com.apple.quarantine").unwrap();
        let value = b"0081;00000000;Safari;";
        // SAFETY: both strings are NUL-terminated and `value` is valid for its length.
        let rc = unsafe {
            libc::setxattr(
                c_path(path).as_ptr(),
                name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
                0,
            )
        };
        assert_eq!(rc, 0, "set the quarantine mark: {}", io::Error::last_os_error());
    }

    /// The length of the list of extended attribute names on `path`: 0 for none.
    fn xattr_list_len(path: &Path) -> isize {
        // SAFETY: a null buffer of size 0 asks only for the length.
        let len = unsafe { libc::listxattr(c_path(path).as_ptr(), std::ptr::null_mut(), 0, libc::XATTR_NOFOLLOW) };
        assert!(len >= 0, "list the attributes: {}", io::Error::last_os_error());
        len
    }

    /// A payload under `root` whose `Hole.app` holds `entry` as its helper, made by `make(entry)`.
    fn payload_with_helper(root: &Path, make: impl FnOnce(&Path)) -> PathBuf {
        let app = root.join("built").join("Hole.app");
        let macos = app.join("Contents").join("MacOS");
        fs::create_dir_all(&macos).unwrap();
        make(&macos.join("hole"));
        let targz = root.join("payload.tar.gz");
        payload_archive::pack_targz(&app, &targz).unwrap();
        targz
    }

    /// A payload whose helper is writable by all, as a careless build leaves it.
    fn payload_with_open_helper(root: &Path) -> PathBuf {
        payload_with_helper(root, |helper| {
            fs::write(helper, HELPER_BYTES).unwrap();
            fs::set_permissions(helper, fs::Permissions::from_mode(0o777)).unwrap();
        })
    }

    fn staged_helper_in(root: &Path) -> PathBuf {
        root.join("PrivilegedHelperTools").join("com.hole.bridge.staged")
    }

    #[skuld::test]
    fn the_staged_helper_is_0755_whatever_mode_the_archive_gives() {
        let tmp = tempfile::tempdir().unwrap();
        let targz = payload_with_open_helper(tmp.path());
        let staged = staged_helper_in(tmp.path());

        imp_macos::extract_to(&targz, &tmp.path().join("state"), &staged, me()).unwrap();

        assert_eq!(fs::symlink_metadata(&staged).unwrap().mode() & 0o7777, 0o755);
        assert_eq!(fs::read(&staged).unwrap(), HELPER_BYTES);
    }

    #[skuld::test]
    fn a_helper_entry_that_is_a_link_is_not_staged() {
        let tmp = tempfile::tempdir().unwrap();
        let secret = tmp.path().join("secret");
        fs::write(&secret, b"not the payload's").unwrap();
        let targz = payload_with_helper(tmp.path(), |helper| {
            std::os::unix::fs::symlink(&secret, helper).unwrap()
        });
        let staged = staged_helper_in(tmp.path());

        let err = imp_macos::extract_to(&targz, &tmp.path().join("state"), &staged, me()).unwrap_err();

        assert!(util::dir::Refusal::from_error(&err).is_some(), "{err:?}");
        assert!(!staged.exists(), "a helper was staged");
    }

    #[skuld::test]
    fn discarding_removes_the_staged_helper_and_leaves_what_else_is_in_its_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let targz = payload_with_open_helper(tmp.path());
        let staged = staged_helper_in(tmp.path());
        imp_macos::extract_to(&targz, &tmp.path().join("state"), &staged, me()).unwrap();
        let installed = staged.with_file_name("com.hole.bridge");
        fs::write(&installed, b"the installed helper").unwrap();

        imp_macos::discard_staged_helper_of(&staged, me());

        assert!(
            fs::symlink_metadata(&staged).is_err(),
            "the staged helper is still there"
        );
        assert_eq!(fs::read(&installed).unwrap(), b"the installed helper");
    }

    #[skuld::test]
    fn discarding_where_nothing_was_staged_is_not_an_error_and_makes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = tmp.path().join("PrivilegedHelperTools");

        // The folder is not there.
        imp_macos::discard_staged_helper_of(&folder.join("com.hole.bridge.staged"), me());
        assert!(!folder.exists(), "the folder was made");

        // The folder is there and the name is not.
        fs::create_dir(&folder).unwrap();
        imp_macos::discard_staged_helper_of(&folder.join("com.hole.bridge.staged"), me());
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 0);
    }

    #[skuld::test]
    fn discarding_a_link_at_the_name_removes_the_link_and_not_its_target() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        fs::write(&target, b"not the helper").unwrap();
        let staged = staged_helper_in(tmp.path());
        fs::create_dir_all(staged.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, &staged).unwrap();

        imp_macos::discard_staged_helper_of(&staged, me());

        assert!(fs::symlink_metadata(&staged).is_err(), "the link is still there");
        assert_eq!(fs::read(&target).unwrap(), b"not the helper");
    }

    /// As root, on the elevated lane (the `TUN` label): only root can leave a staged helper someone else owns.
    mod as_root {
        use super::*;
        use crate::test_support::skuld_fixtures::TUN;

        /// A user that is not root.
        const USER: u32 = 4242;

        #[skuld::test(labels = [TUN], serial = TUN)]
        fn root_owns_the_staged_helper_whoever_owned_what_was_there() {
            assert_eq!(me().0, 0, "the elevated lane runs as root");
            let tmp = tempfile::tempdir().unwrap();
            let targz = payload_with_open_helper(tmp.path());
            let staged = staged_helper_in(tmp.path());
            // What an earlier stage left: a file the user owns, writable by all, with the quarantine mark.
            fs::create_dir_all(staged.parent().unwrap()).unwrap();
            fs::write(&staged, b"left by an earlier stage").unwrap();
            fs::set_permissions(&staged, fs::Permissions::from_mode(0o777)).unwrap();
            quarantine(&staged);
            std::os::unix::fs::chown(&staged, Some(USER), Some(USER)).unwrap();

            imp_macos::extract_to(&targz, &tmp.path().join("state"), &staged, (0, 0)).unwrap();

            let meta = fs::symlink_metadata(&staged).unwrap();
            assert_eq!((meta.uid(), meta.gid()), (0, 0));
            assert_eq!(meta.mode() & 0o7777, 0o755);
            assert_eq!(meta.nlink(), 1);
            assert_eq!(xattr_list_len(&staged), 0, "the staged helper has extended attributes");
            assert_eq!(fs::read(&staged).unwrap(), HELPER_BYTES);
        }
    }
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
}
