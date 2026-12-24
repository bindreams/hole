use super::*;
use crate::dir::testing::{as_unprivileged, plant_link as plant, user_dir, SystemScratch};
use crate::dir::Dir;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

const ROOT: u32 = 0;

fn refusal(result: io::Result<Dir>) -> Refusal {
    let err = result.err().expect("the path must be refused");
    *Refusal::from_error(&err).unwrap_or_else(|| panic!("not a typed refusal: {err:?}"))
}

// Links ---------------------------------------------------------------------------------------------------------------
//
// A test cannot make a root-owned link, or a folder of another user, without being root, and cannot
// be sure what the host's `/` holds. So each case is stated for any runner: the fixtures give what they
// make to an unprivileged user whoever runs the test.

/// The first symlink in `/` that root owns and that leads to a directory: macOS's `/var`, `/etc` and
/// `/tmp`, a merged-usr Linux's `/bin` and `/lib`.
fn system_link() -> PathBuf {
    std::fs::read_dir("/")
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            let meta = std::fs::symlink_metadata(path).unwrap();
            meta.file_type().is_symlink() && meta.uid() == ROOT && path.is_dir()
        })
        .expect(
            "no link owned by root in `/` leads to a directory: this host cannot run the test of the system's links",
        )
}

#[skuld::test]
fn a_link_the_system_owns_in_a_folder_the_system_owns_is_followed() {
    let link = system_link();

    let dir = Dir::open(&link, false, None).unwrap_or_else(|err| panic!("{link:?}: {err:?}"));

    assert_eq!(
        FileIdOf::of(dir.file()),
        FileIdOf::of(&std::fs::File::open(&link).unwrap())
    );
}

#[skuld::test]
fn root_is_the_system_and_every_other_uid_a_user() {
    let meta = |uid| Meta {
        dev: 1,
        ino: 1,
        uid,
        gid: 0,
        mode: 0,
        links: 1,
    };

    assert_eq!(meta(0).owner(), Owner::Privileged);
    for uid in [1, 1000, 65534, u32::MAX] {
        assert_eq!(meta(uid).owner(), Owner::User(uid), "uid {uid}");
    }
}

#[skuld::test]
fn a_link_the_runner_owns_to_a_folder_a_user_owns_is_followed() {
    // As root this is a link the system owns to a user's folder (macOS's `/var/folders/.../T`): followed, and
    // not binding the walk to a user. As anyone else it is that user's link to their own folder.
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    user_dir(&real);
    std::os::unix::fs::symlink(&real, tmp.path().join("link")).unwrap();

    let dir = Dir::open(&tmp.path().join("link"), false, None).unwrap();

    assert_eq!(
        FileIdOf::of(dir.file()),
        FileIdOf::of(&std::fs::File::open(&real).unwrap())
    );
}

#[skuld::test]
fn a_users_link_to_a_folder_the_same_user_owns_is_followed() {
    // A profile folder moved to another disk and linked back.
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    user_dir(&real);
    plant(&real, &tmp.path().join("link"));

    let dir = Dir::open(&tmp.path().join("link"), false, None).unwrap();

    assert_eq!(
        FileIdOf::of(dir.file()),
        FileIdOf::of(&std::fs::File::open(&real).unwrap())
    );
}

#[skuld::test]
fn a_users_link_to_a_folder_the_system_owns_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    plant(Path::new("/etc"), &tmp.path().join("link"));

    assert_eq!(
        refusal(Dir::open(&tmp.path().join("link"), false, None)),
        Refusal::Symlink
    );
}

#[skuld::test]
fn a_users_link_to_a_folder_the_system_owns_is_refused_below_the_link_too() {
    // `/etc` has `ssl`; the folder below the link is still not the user's.
    let tmp = tempfile::tempdir().unwrap();
    plant(Path::new("/etc"), &tmp.path().join("link"));

    assert_eq!(
        refusal(Dir::open(&tmp.path().join("link").join("ssl"), false, None)),
        Refusal::Symlink
    );
}

#[skuld::test]
fn nothing_is_made_in_a_folder_the_system_owns_through_a_users_link() {
    let tmp = tempfile::tempdir().unwrap();
    let scratch = SystemScratch::new();
    plant(scratch.root(), &tmp.path().join("link"));
    let through = tmp.path().join("link").join(scratch.name()).join("state");

    assert_eq!(refusal(Dir::open(&through, true, None)), Refusal::Symlink);

    assert!(
        !scratch.path().exists(),
        "a folder was made in the system's scratch folder"
    );
}

#[skuld::test]
fn a_folder_missing_below_a_users_link_is_made_in_the_users_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    user_dir(&real);
    plant(&real, &tmp.path().join("link"));

    Dir::open(&tmp.path().join("link").join("a").join("b"), true, None).unwrap();

    assert!(real.join("a").join("b").is_dir());
}

#[skuld::test]
fn a_users_link_to_a_missing_folder_makes_the_folder_in_the_users_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("base");
    user_dir(&base);
    let target = base.join("not-yet").join("deeper");
    plant(&target, &tmp.path().join("link"));

    Dir::open(&tmp.path().join("link"), true, None).unwrap();

    assert!(target.is_dir());
}

#[skuld::test]
fn a_users_link_in_a_users_folder_to_the_system_is_refused_after_a_followed_link() {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    user_dir(&real);
    plant(Path::new("/etc"), &real.join("inner"));
    plant(&real, &tmp.path().join("link"));

    assert_eq!(
        refusal(Dir::open(&tmp.path().join("link").join("inner"), false, None)),
        Refusal::Symlink
    );
}

#[skuld::test]
fn a_followed_relative_link_resolves_from_the_directory_it_sits_in() {
    let tmp = tempfile::tempdir().unwrap();
    user_dir(&tmp.path().join("a").join("real"));
    user_dir(&tmp.path().join("b"));
    plant(Path::new("../a/real"), &tmp.path().join("b").join("link"));

    Dir::open(&tmp.path().join("b").join("link").join("made"), true, None).unwrap();

    assert!(tmp.path().join("a").join("real").join("made").is_dir());
}

#[skuld::test]
fn a_followed_absolute_link_resolves_from_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    user_dir(&real);
    plant(&real, &tmp.path().join("link"));

    Dir::open(&tmp.path().join("link").join("made"), true, None).unwrap();

    assert!(real.join("made").is_dir());
}

#[skuld::test]
fn a_link_met_again_after_its_own_resolution_is_not_a_loop() {
    // `link` leads to `real`, where `again` leads back through `link`: the way macOS's `/var` shows up twice in a
    // path under `/var/folders` whose user link points at another `/var/folders` path.
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    user_dir(&real.join("sub"));
    plant(&real, &tmp.path().join("link"));
    plant(&tmp.path().join("link").join("sub"), &real.join("again"));

    let dir = Dir::open(&tmp.path().join("link").join("again"), false, None).unwrap();

    assert_eq!(
        FileIdOf::of(dir.file()),
        FileIdOf::of(&std::fs::File::open(real.join("sub")).unwrap())
    );
}

#[skuld::test]
fn a_link_to_a_path_through_itself_is_a_loop() {
    let tmp = tempfile::tempdir().unwrap();
    user_dir(&tmp.path().join("real"));
    plant(&tmp.path().join("link").join("deeper"), &tmp.path().join("link"));

    assert_eq!(
        refusal(Dir::open(&tmp.path().join("link"), true, None)),
        Refusal::Symlink
    );
}

#[skuld::test]
fn a_loop_of_links_is_refused_not_followed_forever() {
    let tmp = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("b", tmp.path().join("a")).unwrap();
    std::os::unix::fs::symlink("a", tmp.path().join("b")).unwrap();

    assert_eq!(refusal(Dir::open(&tmp.path().join("a"), true, None)), Refusal::Symlink);
}

#[skuld::test]
fn a_parent_component_is_resolved_by_the_directory_in_hand() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join("a")).unwrap();
    std::fs::create_dir(tmp.path().join("b")).unwrap();

    let dir = Dir::open(&tmp.path().join("a").join("..").join("b"), false, None).unwrap();

    assert_eq!(
        FileIdOf::of(dir.file()),
        FileIdOf::of(&std::fs::File::open(tmp.path().join("b")).unwrap())
    );
}

/// `(dev, ino)` of an open file, read independently of the code under test.
#[derive(Debug, PartialEq)]
struct FileIdOf(u64, u64);

impl FileIdOf {
    fn of(file: &File) -> Self {
        let meta = file.metadata().unwrap();
        FileIdOf(meta.dev(), meta.ino())
    }
}

// Ownership of the final directory ------------------------------------------------------------------------------------

fn mine() -> u32 {
    // SAFETY: getuid takes no arguments and cannot fail.
    unsafe { libc::getuid() }
}

#[skuld::test]
fn a_directory_owned_by_neither_the_owner_nor_the_caller_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let me = tmp.path().metadata().unwrap().uid();

    let refused = refusal(Dir::open_as(tmp.path(), false, Some((me + 2, me + 2)), me + 1));

    assert_eq!(refused, Refusal::ForeignOwner { uid: me });
}

#[skuld::test]
fn a_directory_owned_by_the_expected_owner_is_accepted() {
    let tmp = tempfile::tempdir().unwrap();
    let me = tmp.path().metadata().unwrap().uid();

    Dir::open_as(tmp.path(), false, Some((me, me)), me + 1).unwrap();
}

#[skuld::test]
fn a_directory_owned_by_the_caller_is_accepted_for_another_owner() {
    // The state directory a previous run created before it could hand it to the user.
    let tmp = tempfile::tempdir().unwrap();
    let me = tmp.path().metadata().unwrap().uid();

    Dir::open_as(tmp.path(), false, Some((me + 2, me + 2)), me).unwrap();
}

#[skuld::test]
fn no_owner_means_no_ownership_check_on_the_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let me = tmp.path().metadata().unwrap().uid();

    Dir::open_as(tmp.path(), false, None, me + 1).unwrap();
}

#[skuld::test]
fn the_caller_is_the_real_effective_uid() {
    let tmp = tempfile::tempdir().unwrap();

    assert_eq!(caller().unwrap(), tmp.path().metadata().unwrap().uid());
}

// secure / write_atomic ownership -------------------------------------------------------------------------------------

/// Whether this process may give a file to `uid`, as the OS says for a scratch file.
fn may_chown_to(scratch_dir: &Path, uid: u32) -> bool {
    let scratch = scratch_dir.join("scratch");
    std::fs::write(&scratch, b"").unwrap();
    std::os::unix::fs::chown(&scratch, Some(uid), Some(uid)).is_ok()
}

#[skuld::test]
fn secure_sets_the_mode_and_hands_the_directory_to_the_owner_when_the_os_allows() {
    let tmp = tempfile::tempdir().unwrap();
    let dir_path = tmp.path().join("state");
    let foreign = mine() + 2;
    let allowed = may_chown_to(tmp.path(), foreign);
    let dir = Dir::open(&dir_path, true, None).unwrap();

    dir.secure(Some((foreign, foreign)), Some(0o700)).unwrap();

    let meta = std::fs::metadata(&dir_path).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o700);
    assert_eq!(meta.uid() == foreign, allowed, "uid {}", meta.uid());
}

#[cfg(target_os = "macos")]
mod access_lists {
    use super::*;
    use crate::dir::testing::{access_list_of, add_to_access_list, run};

    fn me() -> (u32, u32) {
        // SAFETY: geteuid and getegid take no arguments and cannot fail.
        unsafe { (libc::geteuid(), libc::getegid()) }
    }

    #[skuld::test]
    fn secure_with_an_owner_or_a_mode_takes_every_entry_off_the_directory_and_no_file() {
        for (owner, mode) in [(Some(me()), Some(0o700)), (Some(me()), None), (None, Some(0o700))] {
            let tmp = tempfile::tempdir().unwrap();
            for entry in [
                "everyone allow add_file,file_inherit",
                "everyone allow add_file,file_inherit,only_inherit",
                "everyone deny writeextattr",
            ] {
                add_to_access_list(tmp.path(), entry);
            }
            let file = tmp.path().join("file");
            std::fs::write(&file, b"x").unwrap();
            let inherited = access_list_of(&file);
            assert!(!inherited.is_empty(), "nothing was inherited");

            Dir::open(tmp.path(), false, None).unwrap().secure(owner, mode).unwrap();

            let left = access_list_of(tmp.path());
            assert!(left.is_empty(), "{owner:?} {mode:?}: {left:?}");
            assert_eq!(access_list_of(&file), inherited, "{owner:?} {mode:?}");
        }
    }

    #[skuld::test]
    fn secure_with_neither_an_owner_nor_a_mode_leaves_the_list() {
        let tmp = tempfile::tempdir().unwrap();
        add_to_access_list(tmp.path(), "everyone allow add_file");
        let before = access_list_of(tmp.path());

        Dir::open(tmp.path(), false, None).unwrap().secure(None, None).unwrap();

        assert_eq!(access_list_of(tmp.path()), before);
    }

    /// No change to a folder with the `uchg` flag goes through, so one that is tried shows as an error.
    #[skuld::test]
    fn a_folder_with_no_list_is_handed_over_without_a_change_to_it() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = tmp.path().join("folder");
        std::fs::create_dir(&folder).unwrap();
        assert!(access_list_of(&folder).is_empty());
        let dir = Dir::open(&folder, false, None).unwrap();
        run("/usr/bin/chflags", &["uchg".as_ref(), folder.as_os_str()]);

        let secured = dir.secure(Some(me()), None);

        run("/usr/bin/chflags", &["nouchg".as_ref(), folder.as_os_str()]);
        secured.unwrap();
    }

    #[skuld::test]
    fn a_list_that_cannot_be_taken_off_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = tmp.path().join("folder");
        std::fs::create_dir(&folder).unwrap();
        add_to_access_list(&folder, "everyone allow add_file");
        let dir = Dir::open(&folder, false, None).unwrap();
        run("/usr/bin/chflags", &["uchg".as_ref(), folder.as_os_str()]);

        let secured = dir.secure(Some(me()), None);

        run("/usr/bin/chflags", &["nouchg".as_ref(), folder.as_os_str()]);
        assert_eq!(secured.unwrap_err().raw_os_error(), Some(libc::EPERM));
        assert!(!access_list_of(&folder).is_empty());
    }
}

/// `root` holding `tree`, with the files `tree/a` and `tree/sub/b`, open.
fn a_tree(root: &Path) -> File {
    std::fs::create_dir_all(root.join("tree").join("sub")).unwrap();
    std::fs::write(root.join("tree").join("a"), b"x").unwrap();
    std::fs::write(root.join("tree").join("sub").join("b"), b"x").unwrap();
    File::open(root).unwrap()
}

/// The other process here is one that still works in the tree: it acts after a name was listed and before it is entered.
#[skuld::test]
fn a_name_another_process_removed_first_does_not_fail_the_removal_of_the_tree() {
    for gone in ["a", "b", "sub"] {
        let tmp = tempfile::tempdir().unwrap();
        let root = a_tree(tmp.path());
        let tree = tmp.path().join("tree");

        let removed = remove_tree_with(&root, OsStr::new("tree"), |dir, name| {
            if name == gone {
                match gone {
                    "a" => std::fs::remove_file(tree.join("a")).unwrap(),
                    "b" => std::fs::remove_file(tree.join("sub").join("b")).unwrap(),
                    _ => std::fs::remove_dir_all(tree.join("sub")).unwrap(),
                }
            }
            enter(dir, name)
        });

        removed.unwrap_or_else(|e| panic!("{gone}: {e}"));
        assert!(!tree.exists(), "{gone}");
    }
}

#[skuld::test]
fn what_another_process_adds_to_the_tree_meanwhile_is_removed_too() {
    for added_in in ["", "sub"] {
        let tmp = tempfile::tempdir().unwrap();
        let root = a_tree(tmp.path());
        let tree = tmp.path().join("tree");
        let mut added = false;

        let removed = remove_tree_with(&root, OsStr::new("tree"), |dir, name| {
            if name == "b" && !added {
                added = true;
                std::fs::write(tree.join(added_in).join("late"), b"x").unwrap();
                std::fs::create_dir(tree.join(added_in).join("late folder")).unwrap();
            }
            enter(dir, name)
        });

        assert!(added);
        removed.unwrap_or_else(|e| panic!("{added_in:?}: {e}"));
        assert!(!tree.exists(), "{added_in:?}");
    }
}

/// The other process swaps the folder once this one has it open.
#[skuld::test]
fn what_another_process_puts_at_a_folders_name_meanwhile_is_removed_too() {
    for (swapped, for_a_folder) in [("tree", true), ("sub", true), ("tree", false), ("sub", false)] {
        let tmp = tempfile::tempdir().unwrap();
        let root = a_tree(tmp.path());
        let tree = tmp.path().join("tree");
        let at = if swapped == "tree" {
            tree.clone()
        } else {
            tree.join("sub")
        };
        let mut done = false;

        let removed = remove_tree_with(&root, OsStr::new("tree"), |dir, name| {
            let entered = enter(dir, name);
            if name == swapped && !done {
                done = true;
                std::fs::rename(&at, tmp.path().join("moved away")).unwrap();
                if for_a_folder {
                    std::fs::create_dir(&at).unwrap();
                    std::fs::write(at.join("new"), b"x").unwrap();
                } else {
                    std::fs::write(&at, b"x").unwrap();
                }
            }
            entered
        });

        assert!(done);
        removed.unwrap_or_else(|e| panic!("{swapped}, {for_a_folder}: {e}"));
        assert!(!tree.exists(), "{swapped}, {for_a_folder}");
    }
}

/// The addition comes with the last name of the first listing, so one pass over that listing leaves it.
#[skuld::test]
fn a_directory_that_is_emptied_is_empty_even_if_a_name_is_added_with_the_last_one_listed() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("only"), b"x").unwrap();
    let root = File::open(tmp.path()).unwrap();

    let emptied = empty_with(&root, |dir, name| {
        if name == "only" {
            std::fs::create_dir(tmp.path().join("late")).unwrap();
        }
        enter(dir, name)
    });

    emptied.unwrap();
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
}

#[skuld::test]
fn one_name_that_cannot_go_is_the_error_and_the_others_go() {
    let tmp = tempfile::tempdir().unwrap();
    let root = a_tree(tmp.path());

    let removed = remove_tree_with(&root, OsStr::new("tree"), |dir, name| match name == "b" {
        true => Err(io::Error::from_raw_os_error(libc::EPERM)),
        false => enter(dir, name),
    });

    assert_eq!(removed.unwrap_err().raw_os_error(), Some(libc::EPERM));
    assert!(tmp.path().join("tree").join("sub").join("b").exists());
    assert!(!tmp.path().join("tree").join("a").exists());
}

#[skuld::test]
fn write_atomic_seals_the_file_to_the_owner_and_to_0600() {
    let tmp = tempfile::tempdir().unwrap();
    let foreign = mine() + 2;
    let allowed = may_chown_to(tmp.path(), foreign);
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    dir.write_atomic("state.json".as_ref(), b"x", Some((foreign, foreign)), |_| Ok(()))
        .unwrap();

    let meta = std::fs::metadata(tmp.path().join("state.json")).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o600);
    assert_eq!(meta.uid() == foreign, allowed, "uid {}", meta.uid());
}

#[skuld::test]
fn a_file_swapped_in_after_the_rename_is_not_touched() {
    // The attack on a writer that chowns and chmods the final path after renaming onto it: the name
    // is replaced by a hard link to a file the privileged process owns, and the follow-up
    // re-permissions that file.
    let tmp = tempfile::tempdir().unwrap();
    let victim = tmp.path().join("victim");
    std::fs::write(&victim, b"keep").unwrap();
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
    let before = std::fs::metadata(&victim).unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let foreign = mine() + 2;

    dir.write_atomic_with(
        "state.json".as_ref(),
        b"new",
        Some((foreign, foreign)),
        |_| Ok(()),
        || {
            std::fs::remove_file(tmp.path().join("state.json")).unwrap();
            std::fs::hard_link(&victim, tmp.path().join("state.json")).unwrap();
        },
    )
    .unwrap();

    let after = std::fs::metadata(&victim).unwrap();
    assert_eq!(
        (after.mode(), after.uid(), after.gid()),
        (before.mode(), before.uid(), before.gid())
    );
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
}

#[skuld::test]
fn a_symlink_swapped_in_after_the_rename_is_not_followed() {
    let tmp = tempfile::tempdir().unwrap();
    let victim = tmp.path().join("victim");
    std::fs::write(&victim, b"keep").unwrap();
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
    let before = std::fs::metadata(&victim).unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let foreign = mine() + 2;

    dir.write_atomic_with(
        "state.json".as_ref(),
        b"new",
        Some((foreign, foreign)),
        |_| Ok(()),
        || {
            std::fs::remove_file(tmp.path().join("state.json")).unwrap();
            std::os::unix::fs::symlink(&victim, tmp.path().join("state.json")).unwrap();
        },
    )
    .unwrap();

    let after = std::fs::metadata(&victim).unwrap();
    assert_eq!(
        (after.mode(), after.uid(), after.gid()),
        (before.mode(), before.uid(), before.gid())
    );
}

// Search-only directories on the path ---------------------------------------------------------------------------------
//
// The path calls `Dir` replaces need only search permission on the directories above the file. Root bypasses the
// check, so the walk runs in `as_unprivileged`: a child that has dropped to `nobody` when the runner is root.

/// Restores a directory's mode so the temp dir can be removed even when an assertion fails.
struct Restore(PathBuf, u32);

impl Drop for Restore {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(self.1));
    }
}

#[skuld::test]
fn the_body_of_as_unprivileged_does_not_run_as_root() {
    let tmp = tempfile::tempdir().unwrap();

    // SAFETY: geteuid takes no arguments and cannot fail.
    as_unprivileged(tmp.path(), || assert_ne!(unsafe { libc::geteuid() }, ROOT));
}

#[skuld::test]
fn a_panic_in_the_body_of_as_unprivileged_is_a_panic_in_the_caller() {
    let tmp = tempfile::tempdir().unwrap();

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        as_unprivileged(tmp.path(), || panic!("the body failed"))
    }));

    assert!(result.is_err());
}

#[skuld::test]
fn a_directory_the_caller_can_search_but_not_read_is_walked_through() {
    for mode in [0o311, 0o111] {
        let tmp = tempfile::tempdir().unwrap();
        let leaf = tmp.path().join("a").join("b").join("c");
        std::fs::create_dir_all(&leaf).unwrap();
        let guarded = tmp.path().join("a");
        let _restore = Restore(guarded.clone(), 0o755);
        std::fs::set_permissions(&guarded, std::fs::Permissions::from_mode(mode)).unwrap();

        as_unprivileged(tmp.path(), || {
            let dir = Dir::open(&leaf, false, None).unwrap_or_else(|err| panic!("mode {mode:o}: {err:?}"));
            dir.write_atomic("state.json".as_ref(), b"x", None, |_| Ok(())).unwrap();
        });

        assert_eq!(std::fs::read(leaf.join("state.json")).unwrap(), b"x", "mode {mode:o}");
    }
}

#[skuld::test]
fn a_missing_directory_is_created_below_one_the_caller_can_search_but_not_read() {
    let tmp = tempfile::tempdir().unwrap();
    let guarded = tmp.path().join("a");
    std::fs::create_dir(&guarded).unwrap();
    let _restore = Restore(guarded.clone(), 0o755);
    std::fs::set_permissions(&guarded, std::fs::Permissions::from_mode(0o311)).unwrap();

    as_unprivileged(tmp.path(), || {
        Dir::open(&guarded.join("new").join("deeper"), true, None).unwrap();
    });

    std::fs::set_permissions(&guarded, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(guarded.join("new").join("deeper").is_dir());
}

#[skuld::test]
fn a_symlink_below_a_directory_the_caller_can_only_search_is_followed_by_the_same_rule() {
    let tmp = tempfile::tempdir().unwrap();
    let guarded = tmp.path().join("a");
    user_dir(&guarded.join("real"));
    plant(&guarded.join("real"), &guarded.join("link"));
    plant(Path::new("/etc"), &guarded.join("etc"));
    let _restore = Restore(guarded.clone(), 0o755);
    std::fs::set_permissions(&guarded, std::fs::Permissions::from_mode(0o311)).unwrap();

    as_unprivileged(tmp.path(), || {
        assert!(Dir::open(&guarded.join("link"), false, None).is_ok());
        assert_eq!(refusal(Dir::open(&guarded.join("etc"), false, None)), Refusal::Symlink);
    });
}

// owner_of ------------------------------------------------------------------------------------------------------------

/// A name inside a directory the caller cannot search cannot be examined: the error is the answer, not `None`.
#[skuld::test]
fn owner_of_fails_for_a_name_it_cannot_examine() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("f"), b"x").unwrap();
    let _restore = Restore(tmp.path().to_path_buf(), 0o755);

    as_unprivileged(tmp.path(), || {
        let dir = Dir::open(tmp.path(), false, None).unwrap();
        // Through the held handle: the directory is no longer searchable, and the handle is still open.
        dir.file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .unwrap();

        let err = dir.owner_of("f".as_ref()).unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err:?}");
    });
}

// rename_noreplace ----------------------------------------------------------------------------------------------------

/// Only an answer that says the flag is unavailable is `Unsupported`. `EPERM` is a real refusal (a sticky directory,
/// a security module), not a filesystem without the flag.
#[cfg(target_os = "linux")]
#[skuld::test]
fn only_renameat2_answers_that_mean_it_is_unavailable_are_unsupported() {
    for errno in [libc::ENOSYS, libc::EINVAL, libc::EOPNOTSUPP] {
        assert!(renameat2_unavailable(errno), "errno {errno}");
    }
    for errno in [
        libc::EPERM,
        libc::EEXIST,
        libc::ENOENT,
        libc::EACCES,
        libc::EXDEV,
        libc::EROFS,
    ] {
        assert!(!renameat2_unavailable(errno), "errno {errno}");
    }
}

#[skuld::test]
fn the_real_open_refuses_a_directory_of_a_third_party_only_when_the_caller_can_make_one() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    std::fs::create_dir(&state).unwrap();
    let me = state.metadata().unwrap().uid();
    let made = std::os::unix::fs::chown(&state, Some(me + 7), None).is_ok();

    let opened = Dir::open(&state, false, Some((me + 3, me + 3)));

    match made {
        true => assert_eq!(refusal(opened), Refusal::ForeignOwner { uid: me + 7 }),
        false => assert!(opened.is_ok()),
    }
}

// trusted_appender ====================================================================================================

fn facts(regular: bool, uid: u32) -> Facts {
    Facts { regular, uid, links: 1 }
}

#[skuld::test]
fn a_regular_file_of_the_expected_owner_is_trusted() {
    assert!(trusted_appender(facts(true, 1000), Some((1000, 1000))));
}

#[skuld::test]
fn a_regular_file_of_anyone_else_is_not_trusted_whoever_made_it() {
    // Root's own file is the one a user hard-linked, or one root left before it gave the file away.
    assert!(!trusted_appender(facts(true, ROOT), Some((1000, 1000))));
    assert!(!trusted_appender(facts(true, 1001), Some((1000, 1000))));
}

#[skuld::test]
fn with_no_expected_owner_any_regular_file_is_trusted() {
    assert!(trusted_appender(facts(true, ROOT), None));
    assert!(trusted_appender(facts(true, 1001), None));
}

#[skuld::test]
fn a_file_with_another_name_is_not_trusted_whoever_owns_it() {
    // A name for the file is what a hard link a user planted adds, and appending would change the file at the other
    // name.
    let linked = |uid| Facts {
        regular: true,
        uid,
        links: 2,
    };
    assert!(!trusted_appender(linked(1000), Some((1000, 1000))));
    assert!(!trusted_appender(linked(1000), None));
}

#[skuld::test]
fn a_regular_file_with_one_name_is_the_only_one_the_predicate_accepts() {
    let with = |regular, links| Facts {
        regular,
        uid: 1000,
        links,
    };
    assert!(with(true, 1).is_a_regular_file_with_one_name());
    assert!(!with(true, 2).is_a_regular_file_with_one_name());
    assert!(!with(false, 1).is_a_regular_file_with_one_name());
    assert!(!with(false, 2).is_a_regular_file_with_one_name());
}

#[skuld::test]
fn a_file_that_is_not_regular_is_never_trusted() {
    assert!(!trusted_appender(facts(false, 1000), Some((1000, 1000))));
    assert!(!trusted_appender(facts(false, 1000), None));
}

// Handing over a made folder ------------------------------------------------------------------------------------------
//
// The folder is made by name and handed over after, and the user who owns the parent can swap the name in between.
// What the walk made is a directory its own process owns; anything else at the name is the user's doing.

fn name(text: &str) -> CString {
    CString::new(text).unwrap()
}

/// `give_made_folder` on `hole` in `parent` as a process of uid `maker`, giving to a uid that is neither it nor the
/// runner's.
fn give_as(maker: u32, parent: &Path) -> io::Result<()> {
    let dir = Dir::open(parent, false, None).unwrap();
    give_made_folder(dir.file().as_raw_fd(), &name("hole"), maker, mine() + 2)
}

#[skuld::test]
fn a_new_folder_removed_or_replaced_before_it_is_opened_leaves_a_taken_name() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join("folder")).unwrap();
    std::fs::write(tmp.path().join("file"), b"x").unwrap();
    std::os::unix::fs::symlink("folder", tmp.path().join("link")).unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    // The last is another user's folder: `maker` is not the runner.
    for (at_the_name, maker) in [
        ("gone", mine()),
        ("file", mine()),
        ("link", mine()),
        ("folder", mine() + 1),
    ] {
        let err = open_new_folder(dir.file().as_raw_fd(), &name(at_the_name), maker).expect_err(at_the_name);
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{at_the_name}: {err:?}");
    }
    open_new_folder(dir.file().as_raw_fd(), &name("folder"), mine()).expect("the folder made is opened");
}

#[skuld::test]
fn only_an_error_about_the_name_makes_a_new_folders_name_a_taken_one() {
    // These can come without a `Refusal`: the look that names the reason can find the name changed once more.
    for errno in [libc::ENOENT, libc::ENOTDIR, libc::ELOOP] {
        let err = taken_if_replaced(io::Error::from_raw_os_error(errno));
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{errno}");
    }
    for errno in [libc::EMFILE, libc::ENFILE, libc::ENOMEM, libc::EINTR, libc::EIO] {
        let err = taken_if_replaced(io::Error::from_raw_os_error(errno));
        assert_eq!(err.raw_os_error(), Some(errno));
    }
}

#[skuld::test]
fn a_hard_link_swapped_in_at_a_made_folders_name_is_refused_and_keeps_its_owner() {
    let tmp = tempfile::tempdir().unwrap();
    let victim = tmp.path().join("victim");
    std::fs::write(&victim, b"root's file\n").unwrap();
    std::fs::hard_link(&victim, tmp.path().join("hole")).unwrap();
    let before = std::fs::metadata(&victim).unwrap().uid();

    let err = give_as(mine(), tmp.path()).expect_err("a file is not the folder the walk made");

    assert_eq!(Refusal::from_error(&err), Some(&Refusal::NotDirectory), "{err:?}");
    assert_eq!(std::fs::metadata(&victim).unwrap().uid(), before);
}

#[skuld::test]
fn a_folder_of_someone_else_swapped_in_at_a_made_folders_name_is_refused_and_keeps_its_owner() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join("hole")).unwrap();
    let before = std::fs::metadata(tmp.path().join("hole")).unwrap().uid();

    // The folder is the runner's; the walk is a process of another uid, so it did not make it.
    let err = give_as(mine() + 1, tmp.path()).expect_err("a folder the maker does not own is not one it made");

    assert_eq!(
        Refusal::from_error(&err),
        Some(&Refusal::ForeignOwner { uid: before }),
        "{err:?}"
    );
    assert_eq!(std::fs::metadata(tmp.path().join("hole")).unwrap().uid(), before);
}

#[skuld::test]
fn a_symlink_swapped_in_at_a_made_folders_name_is_refused_and_not_followed() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("target");
    std::fs::create_dir(&target).unwrap();
    std::os::unix::fs::symlink(&target, tmp.path().join("hole")).unwrap();
    let before = std::fs::metadata(&target).unwrap().uid();

    let err = give_as(mine(), tmp.path()).expect_err("a link is not the folder the walk made");

    assert_eq!(Refusal::from_error(&err), Some(&Refusal::Symlink), "{err:?}");
    assert_eq!(std::fs::metadata(&target).unwrap().uid(), before);
}

#[skuld::test]
fn a_fifo_swapped_in_at_a_made_folders_name_is_refused_without_waiting_for_a_peer() {
    let tmp = tempfile::tempdir().unwrap();
    let fifo = name(tmp.path().join("hole").to_str().unwrap());
    // SAFETY: `fifo` is a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

    let err = give_as(mine(), tmp.path()).expect_err("a FIFO is not the folder the walk made");

    assert_eq!(Refusal::from_error(&err), Some(&Refusal::NotDirectory), "{err:?}");
}

#[skuld::test]
fn a_made_folder_that_is_already_the_receivers_needs_no_hand_over() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join("hole")).unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    give_made_folder(dir.file().as_raw_fd(), &name("hole"), mine(), mine()).unwrap();
}
