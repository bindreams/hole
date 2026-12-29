use super::*;

#[cfg(target_os = "windows")]
#[skuld::test]
fn extract_unzips_and_wipes_leftover_staging() {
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

    let images = extract(&zip, &staging).unwrap();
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

fn asset() -> UpdateAsset {
    "hole-1.0.0-windows-amd64.zip".parse().unwrap()
}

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
        reverify(&missing, &asset(), MANIFEST, MANIFEST_MINISIG).is_err(),
        "missing payload must fail closed"
    );
}

#[skuld::test]
fn reverify_rejects_a_directory_payload() {
    let dir = tempfile::tempdir().unwrap();
    assert!(
        reverify(dir.path(), &asset(), MANIFEST, MANIFEST_MINISIG).is_err(),
        "a directory is not a payload file"
    );
}

#[skuld::test]
fn reverify_rejects_a_payload_not_signed_by_the_production_key() {
    // The test manifest is signed by a test keypair, not the production key, so
    // `reverify` (production-key-locked) must reject even a hash-matching payload.
    let dir = tempfile::tempdir().unwrap();
    let payload = dir.path().join("payload");
    std::fs::write(&payload, b"hello world").unwrap();
    let refused = reverify(&payload, &asset(), MANIFEST, MANIFEST_MINISIG).unwrap_err();
    assert!(
        matches!(refused, hole_common::verify::VerifyError::SignatureInvalid(_)),
        "{refused:?}"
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
    let copy = stage_payload(&src, private_dir.path(), || Ok(())).expect("stage must copy into the private dir");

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
    let copy = stage_payload(&src, private_dir.path(), || Ok(())).unwrap();
    assert_eq!(copy, private_dir.path().join(PAYLOAD_FILE));
}

/// The caller chooses the file, so a stop does not wait for the whole of it.
#[skuld::test]
fn stage_payload_stops_between_two_chunks() {
    let src_dir = tempfile::tempdir().unwrap();
    let src = src_dir.path().join("payload.bin");
    std::fs::write(&src, vec![7; 3 * COPY_CHUNK]).unwrap();
    let private_dir = tempfile::tempdir().unwrap();
    let left = std::cell::Cell::new(1);

    let stopped = stage_payload(&src, private_dir.path(), || {
        left.replace(left.get() - 1).gt(&0).then_some(()).ok_or(AdmissionError)
    });

    assert!(matches!(stopped, Err(StageError::Refused(_))), "{stopped:?}");
    let copied = std::fs::metadata(private_dir.path().join(PAYLOAD_FILE)).unwrap().len();
    assert_eq!(copied, COPY_CHUNK as u64);
}

#[skuld::test]
fn stage_payload_copies_a_payload_of_many_chunks_whole() {
    let src_dir = tempfile::tempdir().unwrap();
    let src = src_dir.path().join("payload.bin");
    let payload: Vec<u8> = (0..2 * COPY_CHUNK + 5).map(|i| (i % 251) as u8).collect();
    std::fs::write(&src, &payload).unwrap();
    let private_dir = tempfile::tempdir().unwrap();

    let copy = stage_payload(&src, private_dir.path(), || Ok(())).unwrap();

    assert!(std::fs::read(copy).unwrap() == payload);
}

/// A `TEMP` that goes through a link to another account's folder (a junction to `D:\Temp`) still updates.
#[skuld::test]
fn stage_payload_follows_a_users_link_into_a_folder_of_the_system() {
    let tmp = tempfile::tempdir().unwrap();
    let scratch = util::dir::testing::SystemScratch::new();
    std::fs::write(scratch.path(), b"good").unwrap();
    let link = util::dir::testing::state_dir_linked_to_a_system_folder(tmp.path());
    let private_dir = tempfile::tempdir().unwrap();

    let staged = stage_payload(&link.join(scratch.name()), private_dir.path(), || Ok(()));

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

        let refused = stage_payload(source, private_dir.path(), || Ok(()));

        assert!(matches!(refused, Err(StageError::Source(_))), "{source:?}: {refused:?}");

        assert!(!private_dir.path().join(PAYLOAD_FILE).exists(), "{source:?}");
    }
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
    stage_payload(&src, &private_dir, || Ok(())).unwrap();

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
    let stage = HelperStage {
        path: staged_helper.clone(),
        owner: crate::test_support::macos_files::me(),
    };

    let images = extract_to(&targz, &dir.path().join(".update-staging"), stage).unwrap();
    assert!(images.app.ends_with("Hole.app"));
    assert_eq!(images.helper.path(), staged_helper);
    assert_eq!(std::fs::read(images.helper.path()).unwrap(), b"MACHO");
}

/// What the update stages for root to run: a new file, given to the owner with mode 0755, whatever the archive's
/// entry or an earlier stage left.
#[cfg(target_os = "macos")]
mod staged_helper {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    use super::{imp_macos, HelperStage};
    use crate::test_support::macos_files::{me, quarantine, xattr_list_len};

    const HELPER_BYTES: &[u8] = b"the next hole binary";

    /// A payload whose `Hole.app` holds the helper `make` creates.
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

    /// The test's own stage at `path`.
    fn stage_at(path: &Path) -> HelperStage {
        HelperStage {
            path: path.to_path_buf(),
            owner: me(),
        }
    }

    #[skuld::test]
    fn the_staged_helper_is_0755_whatever_mode_the_archive_gives() {
        let tmp = tempfile::tempdir().unwrap();
        let targz = payload_with_open_helper(tmp.path());
        let staged = staged_helper_in(tmp.path());

        let _images = imp_macos::extract_to(&targz, &tmp.path().join("state"), stage_at(&staged)).unwrap();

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

        let err = imp_macos::extract_to(&targz, &tmp.path().join("state"), stage_at(&staged)).unwrap_err();

        assert!(util::dir::Refusal::from_error(&err).is_some(), "{err:?}");
        assert!(!staged.exists(), "a helper was staged");
    }

    #[skuld::test]
    fn discarding_removes_the_staged_helper_and_leaves_what_else_is_in_its_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let targz = payload_with_open_helper(tmp.path());
        let staged = staged_helper_in(tmp.path());
        let _images = imp_macos::extract_to(&targz, &tmp.path().join("state"), stage_at(&staged)).unwrap();
        let installed = staged.with_file_name("com.hole.bridge");
        fs::write(&installed, b"the installed helper").unwrap();

        super::discard_staged_helper(&stage_at(&staged));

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
        super::discard_staged_helper(&stage_at(&folder.join("com.hole.bridge.staged")));
        assert!(!folder.exists(), "the folder was made");

        // The folder is there and the name is not.
        fs::create_dir(&folder).unwrap();
        super::discard_staged_helper(&stage_at(&folder.join("com.hole.bridge.staged")));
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

        super::discard_staged_helper(&stage_at(&staged));

        assert!(fs::symlink_metadata(&staged).is_err(), "the link is still there");
        assert_eq!(fs::read(&target).unwrap(), b"not the helper");
    }

    #[skuld::test]
    fn images_dropped_before_a_swap_leave_no_staged_helper() {
        let tmp = tempfile::tempdir().unwrap();
        let targz = payload_with_open_helper(tmp.path());
        let staged = staged_helper_in(tmp.path());
        let images = imp_macos::extract_to(&targz, &tmp.path().join("state"), stage_at(&staged)).unwrap();
        assert!(staged.exists());

        drop(images);

        assert!(
            fs::symlink_metadata(&staged).is_err(),
            "the staged helper outlived its images"
        );
    }

    #[skuld::test]
    fn a_helper_the_swap_took_is_not_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let targz = payload_with_open_helper(tmp.path());
        let staged = staged_helper_in(tmp.path());
        let images = imp_macos::extract_to(&targz, &tmp.path().join("state"), stage_at(&staged)).unwrap();

        images.helper.swapped_in();

        assert_eq!(fs::read(&staged).unwrap(), HELPER_BYTES);
    }

    /// The update awaits the extract on a blocking task. A runtime that is dropped drops the update, and the extract runs
    /// to its end with nobody to take its images.
    #[skuld::test]
    fn an_extract_nobody_waits_for_any_more_leaves_no_staged_helper() {
        let tmp = tempfile::tempdir().unwrap();
        let targz = payload_with_open_helper(tmp.path());
        let staged = staged_helper_in(tmp.path());
        let state = tmp.path().join("state");
        let (started_tx, started) = std::sync::mpsc::channel();
        let (go, go_rx) = std::sync::mpsc::channel::<()>();
        let (extracted_tx, extracted) = std::sync::mpsc::channel();
        let rt = crate::test_support::rt();

        let stage = stage_at(&staged);
        let task = rt.spawn_blocking(move || {
            started_tx.send(()).unwrap();
            go_rx.recv().unwrap();
            let images = imp_macos::extract_to(&targz, &state, stage);
            extracted_tx.send(images.is_ok()).unwrap();
            images
        });
        started.recv().unwrap();
        drop(task);
        go.send(()).unwrap();
        // Waits for the blocking task to end.
        drop(rt);

        assert!(extracted.recv().unwrap(), "the extract failed");
        assert!(
            fs::symlink_metadata(&staged).is_err(),
            "the staged helper outlived the extract"
        );
    }

    /// As root, on the elevated lane (the `TUN` label): only root can leave a staged helper someone else owns.
    mod as_root {
        use super::*;
        use crate::test_support::macos_files::USER;
        use crate::test_support::skuld_fixtures::TUN;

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

            let root = HelperStage {
                path: staged.clone(),
                owner: (0, 0),
            };
            let _images = imp_macos::extract_to(&targz, &tmp.path().join("state"), root).unwrap();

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
// extract SURFACES that error — a two-`.app` archive fails loud.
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
    let err = extract(&targz, &dir.path().join(".update-staging")).unwrap_err();
    assert!(err.to_string().contains("exactly one .app"), "got: {err}");
}

/// Where an update stages on macOS, checked before anything is written.
#[cfg(target_os = "macos")]
mod staging_folders {
    use super::*;
    use crate::test_support::macos_files::{access_list_of, add_to_access_list, me};
    use crate::unsafe_folders::{Cause, Purpose, UnsafeFolder, UnsafeFolders};
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    /// `db/hole/state` under `root`, each as an install leaves it, with the copy an update cut short left.
    fn service_in(root: &Path) -> ServiceFolder {
        let db = root.join("db");
        let hole = db.join("hole");
        let state = hole.join("state");
        for (folder, mode) in [(&db, 0o755), (&hole, 0o755), (&state, 0o700)] {
            fs::create_dir(folder).unwrap();
            fs::set_permissions(folder, fs::Permissions::from_mode(mode)).unwrap();
        }
        let left = StagingFolders::in_folder(&state);
        fs::create_dir(left.payload()).unwrap();
        fs::write(left.payload().join(PAYLOAD_FILE), b"left").unwrap();
        ServiceFolder {
            path: state,
            checked_above: 2,
            owner: me(),
        }
    }

    fn unsafe_folders(result: Result<StagingFolders, StagingFoldersError>) -> UnsafeFolders {
        match result {
            Err(StagingFoldersError::Unsafe(refusal)) => refusal,
            other => panic!("not refused for its folders: {other:?}"),
        }
    }

    fn for_an_update(folders: Vec<UnsafeFolder>) -> UnsafeFolders {
        UnsafeFolders {
            purpose: Purpose::UpdateFiles,
            folders,
        }
    }

    #[skuld::test]
    fn the_services_folder_is_the_documented_one_checked_from_the_systems() {
        assert_eq!(
            ServiceFolder::system(),
            ServiceFolder {
                path: "/var/db/hole/state".into(),
                checked_above: 2,
                owner: (0, 0),
            }
        );
    }

    #[skuld::test]
    fn an_update_stages_in_a_service_folder_only_its_owner_can_change() {
        let tmp = tempfile::tempdir().unwrap();
        let service = service_in(tmp.path());

        let folders = StagingFolders::new(&service.path, Some(&service)).unwrap();

        assert_eq!(folders.payload(), service.path.join(".update-payload"));
        assert_eq!(folders.images(), service.path.join(".update-staging"));
    }

    #[skuld::test]
    fn a_missing_service_folder_is_made_one_only_its_owner_can_change() {
        let tmp = tempfile::tempdir().unwrap();
        let service = service_in(tmp.path());
        fs::remove_dir_all(tmp.path().join("db/hole")).unwrap();

        StagingFolders::new(&service.path, Some(&service)).unwrap();

        for made in [tmp.path().join("db/hole"), service.path.clone()] {
            let found = fs::metadata(&made).unwrap();
            assert_eq!((found.uid(), found.mode() & 0o7777), (me().0, 0o755), "{made:?}");
        }
    }

    #[skuld::test]
    fn each_folder_on_the_way_that_others_can_change_is_refused_and_left_as_it_is() {
        for at in ["db", "db/hole", "db/hole/state"] {
            for (mode, entry, cause) in [
                (0o777, None, Cause::Mode { mode: 0o777 }),
                (0o755, Some("everyone allow add_file,delete_child"), Cause::AccessList),
            ] {
                let tmp = tempfile::tempdir().unwrap();
                let service = service_in(tmp.path());
                let folder = tmp.path().join(at);
                fs::set_permissions(&folder, fs::Permissions::from_mode(mode)).unwrap();
                if let Some(entry) = entry {
                    add_to_access_list(&folder, entry);
                }
                let list = access_list_of(&folder);

                let refusal = unsafe_folders(StagingFolders::new(&service.path, Some(&service)));

                let expected = UnsafeFolder {
                    path: folder.clone(),
                    causes: vec![cause.clone()],
                };
                assert_eq!(refusal, for_an_update(vec![expected]), "{at}, {cause:?}");
                assert_eq!(fs::metadata(&folder).unwrap().mode() & 0o7777, mode, "{at}, {cause:?}");
                assert_eq!(access_list_of(&folder), list, "{at}, {cause:?}");
                let left = service.path.join(PAYLOAD_NAME).join(PAYLOAD_FILE);
                assert_eq!(fs::read(left).unwrap(), b"left", "{at}, {cause:?}");
            }
        }
    }

    #[skuld::test]
    fn folders_of_another_account_are_refused() {
        assert_ne!(me().0, 0, "root is trusted whoever is expected");
        let tmp = tempfile::tempdir().unwrap();
        let mut service = service_in(tmp.path());
        service.owner = (0, 0);

        let refusal = unsafe_folders(StagingFolders::new(&service.path, Some(&service)));

        let theirs = ["db", "db/hole", "db/hole/state"].map(|at| UnsafeFolder {
            path: tmp.path().join(at),
            causes: vec![Cause::Owner { uid: me().0 }],
        });
        assert_eq!(refusal, for_an_update(theirs.to_vec()));
    }

    #[skuld::test]
    fn a_link_in_place_of_holes_folder_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let service = service_in(tmp.path());
        let hole = tmp.path().join("db/hole");
        let elsewhere = tmp.path().join("elsewhere");
        fs::rename(&hole, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &hole).unwrap();

        let refusal = unsafe_folders(StagingFolders::new(&service.path, Some(&service)));

        let expected = UnsafeFolder {
            path: hole,
            causes: vec![Cause::Link],
        };
        assert_eq!(refusal, for_an_update(vec![expected]));
    }

    #[skuld::test]
    fn a_bridge_a_person_started_is_refused_in_the_services_folder_too() {
        let tmp = tempfile::tempdir().unwrap();
        let service = service_in(tmp.path());

        match StagingFolders::new(&service.path, None) {
            Err(StagingFoldersError::NotTheService(found)) => assert_eq!(found, service.path),
            other => panic!("taken for the service: {other:?}"),
        }
    }

    #[skuld::test]
    fn a_bridge_with_another_state_folder_is_refused_however_safe_the_folder_is() {
        let tmp = tempfile::tempdir().unwrap();
        let service = service_in(tmp.path());
        let own = tmp.path().join("own");
        fs::create_dir(&own).unwrap();
        fs::set_permissions(&own, fs::Permissions::from_mode(0o700)).unwrap();

        match StagingFolders::new(&own, Some(&service)) {
            Err(StagingFoldersError::NotTheService(found)) => assert_eq!(found, own),
            other => panic!("not refused as another folder: {other:?}"),
        }
    }
}
