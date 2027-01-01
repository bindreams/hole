use super::testing::{plant_link, user_dir, SystemScratch};
use super::*;
use std::ffi::OsString;
use std::path::PathBuf;

// Fixtures ------------------------------------------------------------------------------------------------------------

/// A symlink to the file `target` at `link`, of the kind an unprivileged user can plant.
fn plant_file_symlink(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(target, link).unwrap();
}

fn names(dir: &Path) -> Vec<OsString> {
    let mut found: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    found.sort();
    found
}

fn refusal(result: io::Result<Dir>) -> Refusal {
    let err = result.err().expect("the path must be refused");
    *Refusal::from_error(&err).unwrap_or_else(|| panic!("not a typed refusal: {err:?}"))
}

fn kind<T>(result: io::Result<T>) -> Option<io::ErrorKind> {
    result.err().map(|e| e.kind())
}

fn name(s: &str) -> OsString {
    OsString::from(s)
}

// open ================================================================================================================

#[skuld::test]
fn an_existing_directory_opens() {
    let tmp = tempfile::tempdir().unwrap();
    Dir::open(tmp.path(), false, None).unwrap();
}

#[skuld::test]
fn a_missing_directory_is_not_created_unless_asked() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("a").join("b");

    let err = Dir::open(&missing, false, None).err().expect("nothing to open");

    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert!(names(tmp.path()).is_empty());
}

#[skuld::test]
fn missing_components_are_created_when_asked() {
    let tmp = tempfile::tempdir().unwrap();
    let deep = tmp.path().join("a").join("b").join("c");

    Dir::open(&deep, true, None).unwrap();

    assert!(deep.is_dir());
}

#[skuld::test]
fn a_directory_that_exists_is_opened_not_recreated_when_asked_to_create() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("kept"), b"x").unwrap();

    Dir::open(tmp.path(), true, None).unwrap();

    assert_eq!(std::fs::read(tmp.path().join("kept")).unwrap(), b"x");
}

#[skuld::test]
fn a_link_to_a_folder_the_system_owns_as_the_last_component_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let scratch = SystemScratch::new();
    let link = tmp.path().join("state");
    plant_link(scratch.root(), &link);

    for create in [false, true] {
        assert_eq!(
            refusal(Dir::open(&link, create, None)),
            Refusal::Symlink,
            "create {create}"
        );
    }
}

#[skuld::test]
fn nothing_is_made_through_a_link_to_a_folder_the_system_owns_as_a_parent_component() {
    let tmp = tempfile::tempdir().unwrap();
    let scratch = SystemScratch::new();
    let link = tmp.path().join("hole");
    plant_link(scratch.root(), &link);
    let below = link.join(scratch.name());

    // Both the state directory and a missing directory below it.
    for path in [below.join("state"), below.join("state").join("deeper")] {
        assert_eq!(refusal(Dir::open(&path, true, None)), Refusal::Symlink, "{path:?}");
    }
    assert!(!scratch.path().exists(), "something was made in the system's folder");
}

#[skuld::test]
fn a_file_where_a_directory_belongs_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("file");
    std::fs::write(&file, b"").unwrap();

    for path in [file.clone(), file.join("below")] {
        assert_eq!(refusal(Dir::open(&path, true, None)), Refusal::NotDirectory, "{path:?}");
    }
}

#[skuld::test]
fn a_relative_path_is_resolved_from_the_current_directory() {
    // The test binary is one process; nothing here changes the current directory.
    let cwd = std::env::current_dir().unwrap();
    assert!(cwd.is_absolute());
    let relative = PathBuf::from(".");
    Dir::open(&relative, false, None).unwrap();
}

#[skuld::test]
fn the_system_temp_dir_is_reachable_but_a_link_in_it_leads_only_to_the_users_folders() {
    // `temp_dir()` may itself be reached through system links (macOS: `/var`).
    let tmp = tempfile::tempdir().unwrap();
    let mine = tmp.path().join("mine");
    user_dir(&mine);
    plant_link(&mine, &tmp.path().join("to-mine"));
    plant_link(SystemScratch::new().root(), &tmp.path().join("to-the-system"));

    Dir::open(tmp.path(), false, None).unwrap();
    Dir::open(&tmp.path().join("to-mine"), false, None).unwrap();
    assert_eq!(
        refusal(Dir::open(&tmp.path().join("to-the-system"), false, None)),
        Refusal::Symlink
    );
}

// A walk's link budget ------------------------------------------------------------------------------------------------
//
// A user plants the links, and the walk is a privileged process's. The bound on how many it follows is the one the
// OS applies to a path: Linux `MAXSYMLINKS` 40 (`include/linux/namei.h`), macOS `MAXSYMLINKS` 32 (xnu
// `bsd/sys/param.h`), Windows 63 reparse points in a path (learn.microsoft.com, "Symbolic link programming
// considerations"). The numbers here are the OS's, written again so that a wrong constant in the code fails.

#[cfg(target_os = "linux")]
const OS_LINK_LIMIT: usize = 40;
#[cfg(windows)]
const OS_LINK_LIMIT: usize = 63;
#[cfg(not(any(target_os = "linux", windows)))]
const OS_LINK_LIMIT: usize = 32;

/// A temp dir and its path with no link in it. macOS's temp dir sits below `/var -> private/var`, and every
/// absolute link target built on such a path walks that link again, so the OS's bound is hit by a chain much
/// shorter than the one the test builds.
fn tempdir_with_no_link_in_its_path() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().canonicalize().unwrap();
    (tmp, path)
}

/// `dir/l1 -> dir/l2 -> ... -> dir/l<n> -> dir/real`, every link absolute and the user's; returns `dir/l1`. `dir`
/// must have no link in its path (see [`tempdir_with_no_link_in_its_path`]).
fn linear_chain(dir: &Path, n: usize) -> PathBuf {
    assert_eq!(
        dir.canonicalize().unwrap(),
        dir,
        "a link in the path of the chain's folder"
    );
    user_dir(&dir.join("real"));
    // Last first: a junction cannot point at a name that is not there yet.
    for k in (1..=n).rev() {
        let target = match k == n {
            true => dir.join("real"),
            false => dir.join(format!("l{}", k + 1)),
        };
        plant_link(&target, &dir.join(format!("l{k}")));
    }
    dir.join("l1")
}

/// `dir/l<k> -> dir/l<k+1>/l<k+1>` and `dir/l<n> -> dir`: each link names the next one twice, so a walk that
/// follows every mention does `2^n` steps. Returns `dir/l1`.
fn branching_chain(dir: &Path, n: usize) -> PathBuf {
    for k in (1..=n).rev() {
        let target = match k == n {
            true => dir.to_path_buf(),
            false => dir.join(format!("l{}", k + 1)).join(format!("l{}", k + 1)),
        };
        plant_link(&target, &dir.join(format!("l{k}")));
    }
    dir.join("l1")
}

#[skuld::test]
fn a_chain_of_as_many_links_as_the_os_allows_in_a_path_is_walked() {
    let (_tmp, path) = tempdir_with_no_link_in_its_path();
    let start = linear_chain(&path, OS_LINK_LIMIT);
    // The OS agrees that the path is fine.
    assert!(std::fs::metadata(&start).unwrap().is_dir());

    let dir = Dir::open(&start, false, None).unwrap();

    assert_eq!(
        FileId::of(dir.file()).unwrap(),
        FileId::of(Dir::open(&path.join("real"), false, None).unwrap().file()).unwrap()
    );
}

#[skuld::test]
fn a_chain_of_one_more_link_than_the_os_allows_is_refused() {
    let (_tmp, path) = tempdir_with_no_link_in_its_path();
    let start = linear_chain(&path, OS_LINK_LIMIT + 1);
    // The OS refuses the path too.
    assert!(std::fs::metadata(&start).is_err());

    assert_eq!(refusal(Dir::open(&start, false, None)), Refusal::Symlink);
}

#[skuld::test]
fn links_that_each_name_the_next_twice_are_refused_and_not_walked_in_exponential_time() {
    let (_tmp, path) = tempdir_with_no_link_in_its_path();
    let start = branching_chain(&path, 40);

    assert_eq!(refusal(Dir::open(&start, true, None)), Refusal::Symlink);
}

// Folders made below a user's link ------------------------------------------------------------------------------------
//
// The walk is bound to the owner of a link it followed and ends and creates only in that owner's folders. A folder
// a privileged process made there is the system's on disk (Windows: Administrators'), so unless it is handed over,
// the next walk through the same link meets a folder that is not the user's and refuses the process's own folders.
// Run elevated (root; an elevated Windows token) to observe the difference; as the user, a made folder is the
// user's already.

/// Who owns `path` itself, in a form that compares.
#[cfg(unix)]
fn owner_of(path: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).unwrap().uid()
}

#[cfg(windows)]
fn owner_of(path: &Path) -> Vec<u8> {
    use std::os::windows::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .access_mode(::windows::Win32::Storage::FileSystem::READ_CONTROL.0)
        .share_mode(7)
        .custom_flags(::windows::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)
        .unwrap();
    match platform::owner_of(&file).unwrap() {
        trail::Owner::Privileged => b"privileged".to_vec(),
        trail::Owner::User(sid) => sid,
    }
}

/// `tmp/link -> tmp/profile`, both the user's; returns the path of a folder two levels below the link.
fn two_levels_below_a_users_link(tmp: &Path) -> PathBuf {
    user_dir(&tmp.join("profile"));
    plant_link(&tmp.join("profile"), &tmp.join("link"));
    tmp.join("link").join("hole").join("state")
}

#[skuld::test]
fn every_folder_made_below_a_users_link_is_given_to_the_links_owner() {
    let tmp = tempfile::tempdir().unwrap();
    let path = two_levels_below_a_users_link(tmp.path());

    Dir::open(&path, true, None).unwrap();

    let profile = owner_of(&tmp.path().join("profile"));
    assert_eq!(owner_of(&tmp.path().join("profile").join("hole")), profile);
    assert_eq!(
        owner_of(&tmp.path().join("profile").join("hole").join("state")),
        profile
    );
}

#[skuld::test]
fn a_second_walk_through_a_users_link_accepts_the_folders_the_first_walk_made() {
    let tmp = tempfile::tempdir().unwrap();
    let path = two_levels_below_a_users_link(tmp.path());

    Dir::open(&path, true, None).unwrap();

    Dir::open(&path, true, None).unwrap();
    Dir::open(&path, false, None).unwrap();
    // And a folder below the ones made before.
    Dir::open(&path.join("deeper"), true, None).unwrap();
    Dir::open(&path.join("deeper"), true, None).unwrap();
}

/// The ids a test may give a file to: another account's when it runs as root, its own otherwise.
#[cfg(unix)]
fn a_receiver(tmp: &Path) -> (u32, u32) {
    let (uid, gid) = lstat_owner(tmp).unwrap();
    match uid {
        0 => (4242, 4243),
        uid => (uid, gid),
    }
}

/// As root, the folders on the way go to the owner too; anyone else's are theirs already.
#[cfg(unix)]
#[skuld::test]
fn every_folder_made_for_an_owner_is_given_to_it() {
    let tmp = tempfile::tempdir().unwrap();
    let owner = a_receiver(tmp.path());

    Dir::open(&tmp.path().join("a").join("b"), true, Some(owner)).unwrap();

    assert_eq!(lstat_owner(&tmp.path().join("a")), Some(owner));
    assert_eq!(lstat_owner(&tmp.path().join("a").join("b")), Some(owner));
}

// Route ---------------------------------------------------------------------------------------------------------------

#[skuld::test]
fn a_route_counts_the_folders_an_open_would_make() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join("there")).unwrap();
    testing::plant_link(&tmp.path().join("gone").join("deeper"), &tmp.path().join("link"));

    for (path, missing) in [
        ("there", 0),
        ("new", 1),
        ("there/new/below", 2),
        ("there/../new", 1),
        ("link", 2),
        ("link/below", 3),
    ] {
        assert_eq!(Route::of(&tmp.path().join(path)).unwrap().missing, missing, "{path}");
    }
}

/// Windows takes the `..` out of a path before anything is looked up.
#[cfg(unix)]
#[skuld::test]
fn a_path_that_leaves_a_missing_folder_has_no_route() {
    let tmp = tempfile::tempdir().unwrap();

    let error = Route::of(&tmp.path().join("new").join("..").join("other")).unwrap_err();

    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    assert_eq!(error.to_string(), "the path leads out of a folder that is not there");
}

#[skuld::test]
fn a_route_names_the_folders_it_goes_through() {
    let tmp = tempfile::tempdir().unwrap();
    let (real, below) = (tmp.path().join("real"), tmp.path().join("real").join("below"));
    std::fs::create_dir_all(&below).unwrap();
    testing::plant_link(&real, &tmp.path().join("link"));
    let id = |path: &Path| FileId::of(Dir::open(path, false, None).unwrap().file()).unwrap();

    let there = Route::of(&tmp.path().join("link").join("below")).unwrap();
    let missing = Route::of(&real.join("new").join("newer")).unwrap();

    assert!(there.through.contains(&id(&real)));
    assert_eq!(there.through.last(), Some(&id(&below)));
    assert_eq!(missing.through.last(), Some(&id(&real)));
}

// take_file -----------------------------------------------------------------------------------------------------------

#[cfg(unix)]
#[skuld::test]
fn a_taken_file_is_the_owners_with_the_mode_cut_down() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let owner = a_receiver(tmp.path());

    for (before, cut_to, after) in [(0o666, 0o600, 0o600), (0o666, 0o644, 0o644), (0o440, 0o644, 0o640)] {
        let path = tmp.path().join("f");
        std::fs::write(&path, b"x").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(before)).unwrap();

        dir.take_file(&name("f"), owner, cut_to).unwrap();

        assert_eq!(lstat_owner(&path), Some(owner));
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777, after);
        std::fs::remove_file(&path).unwrap();
    }
}

#[cfg(unix)]
#[skuld::test]
fn what_is_not_a_file_with_one_name_is_not_taken() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let owner = a_receiver(tmp.path());
    let real = tmp.path().join("real");
    std::fs::write(&real, b"x").unwrap();
    std::fs::hard_link(&real, tmp.path().join("second")).unwrap();
    plant_file_symlink(&real, &tmp.path().join("link"));
    std::fs::create_dir(tmp.path().join("folder")).unwrap();
    let _socket = std::os::unix::net::UnixListener::bind(tmp.path().join("s")).unwrap();
    let as_found = || {
        let meta = std::fs::metadata(&real).unwrap();
        (meta.uid(), meta.gid(), meta.mode())
    };
    let before = as_found();

    for (taken, refusal) in [
        ("second", Refusal::SecondName),
        ("link", Refusal::Symlink),
        ("folder", Refusal::NotRegular),
        ("s", Refusal::NotRegular),
    ] {
        let err = dir.take_file(&name(taken), owner, 0o600).unwrap_err();
        assert_eq!(Refusal::from_error(&err), Some(&refusal), "{taken}: {err:?}");
    }

    assert_eq!(as_found(), before);
}

// open_file / id_of / unlink ==========================================================================================

#[skuld::test]
fn open_file_creates_then_reopens_and_the_two_are_the_same_file() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    let created = dir
        .open_file(&name("lock"), OpenFile::CreateNew { mode: 0o600 })
        .unwrap();
    let again = dir.open_file(&name("lock"), OpenFile::Existing).unwrap();

    assert_eq!(FileId::of(&created).unwrap(), FileId::of(&again).unwrap());
    assert_eq!(dir.id_of(&name("lock")).unwrap(), Some(FileId::of(&created).unwrap()));
    assert!(tmp.path().join("lock").is_file());
}

#[skuld::test]
fn creating_over_a_taken_name_fails_with_already_exists() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    std::fs::write(tmp.path().join("taken"), b"theirs").unwrap();

    let err = dir
        .open_file(&name("taken"), OpenFile::CreateNew { mode: 0o600 })
        .err()
        .unwrap();

    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(tmp.path().join("taken")).unwrap(), b"theirs");
}

#[skuld::test]
fn a_missing_name_is_not_found_and_has_no_id() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    let err = dir.open_file(&name("absent"), OpenFile::Existing).err().unwrap();

    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert_eq!(dir.id_of(&name("absent")).unwrap(), None);
    assert_eq!(
        dir.unlink(&name("absent")).err().unwrap().kind(),
        io::ErrorKind::NotFound
    );
}

// owner_of ------------------------------------------------------------------------------------------------------------

/// The `(uid, gid)` the system reports for `path` itself, a link not followed. Windows has no such pair.
fn lstat_owner(path: &Path) -> Option<(u32, u32)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path).unwrap();
        Some((meta.uid(), meta.gid()))
    }
    #[cfg(windows)]
    {
        let _ = path;
        None
    }
}

#[skuld::test]
fn owner_of_says_the_owner_of_a_file() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    std::fs::write(tmp.path().join("f"), b"x").unwrap();

    assert_eq!(dir.owner_of(&name("f")).unwrap(), lstat_owner(&tmp.path().join("f")));
}

#[skuld::test]
fn owner_of_says_none_for_an_absent_name() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    assert_eq!(dir.owner_of(&name("absent")).unwrap(), None);
}

/// A link is not a file whose owner a writer may keep: refused, never followed to its target's owner.
#[cfg(unix)]
#[skuld::test]
fn owner_of_refuses_a_link() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    std::fs::write(tmp.path().join("target"), b"x").unwrap();
    plant_file_symlink(&tmp.path().join("target"), &tmp.path().join("link"));

    let err = dir.owner_of(&name("link")).unwrap_err();
    assert_eq!(Refusal::from_error(&err), Some(&Refusal::NotRegular), "{err:?}");
}

/// A second name is what a hard link a user planted adds; the owner of such a file is not the writer's to keep.
#[cfg(unix)]
#[skuld::test]
fn owner_of_refuses_a_file_with_a_second_name() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    std::fs::write(tmp.path().join("f"), b"x").unwrap();
    std::fs::hard_link(tmp.path().join("f"), tmp.path().join("second")).unwrap();

    let err = dir.owner_of(&name("f")).unwrap_err();
    assert_eq!(Refusal::from_error(&err), Some(&Refusal::SecondName), "{err:?}");
}

// are_one_file --------------------------------------------------------------------------------------------------------

#[skuld::test]
fn two_names_are_one_file_only_when_that_file_has_two_names() {
    let (a, b) = ((1, 10), (1, 11));
    for (first, second, one_file) in [
        (Some((a, 2)), Some((a, 2)), true),
        (Some((a, 3)), Some((a, 3)), true),
        // Two files whose 64-bit ids agree, as they can on ReFS.
        (Some((a, 1)), Some((a, 1)), false),
        (Some((a, 2)), Some((b, 2)), false),
        (Some((a, 2)), None, false),
        (None, Some((a, 2)), false),
        (None, None, false),
    ] {
        assert_eq!(is_one_file(first, second), one_file, "{first:?} and {second:?}");
    }
}

#[skuld::test]
fn a_hard_link_and_its_original_are_one_file_and_a_copy_is_not() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    std::fs::write(tmp.path().join("a"), b"x").unwrap();
    std::fs::write(tmp.path().join("copy"), b"x").unwrap();
    std::fs::hard_link(tmp.path().join("a"), tmp.path().join("link")).unwrap();

    for (other, one_file) in [("link", true), ("copy", false), ("absent", false)] {
        assert_eq!(dir.are_one_file(&name("a"), &name(other)).unwrap(), one_file, "{other}");
    }
}

#[skuld::test]
fn unlink_removes_the_name_and_not_what_a_symlink_points_at() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let victim = tmp.path().join("victim");
    std::fs::write(&victim, b"keep").unwrap();
    let file_target = tmp.path().join("target-dir");
    std::fs::create_dir(&file_target).unwrap();
    plant_link(&file_target, &tmp.path().join("link"));

    dir.unlink(&name("link")).unwrap();

    assert!(std::fs::symlink_metadata(tmp.path().join("link")).is_err());
    assert!(file_target.is_dir());
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
}

#[skuld::test]
fn a_name_that_is_not_one_file_name_is_refused_by_every_operation() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    for bad in ["", ".", "..", "a/b", "a\\b", "/abs"] {
        let bad = name(bad);
        // `a\b` is one name on unix; the point is that no operation resolves a path.
        if cfg!(unix) && bad == "a\\b" {
            continue;
        }
        assert_eq!(
            kind(dir.open_file(&bad, OpenFile::Existing)),
            Some(io::ErrorKind::InvalidInput),
            "{bad:?}"
        );
        assert_eq!(kind(dir.id_of(&bad)), Some(io::ErrorKind::InvalidInput), "{bad:?}");
        assert_eq!(
            kind(dir.are_one_file(&name("a"), &bad)),
            Some(io::ErrorKind::InvalidInput),
            "{bad:?}"
        );
        assert_eq!(kind(dir.owner_of(&bad)), Some(io::ErrorKind::InvalidInput), "{bad:?}");
        assert_eq!(kind(dir.unlink(&bad)), Some(io::ErrorKind::InvalidInput), "{bad:?}");
        #[cfg(unix)]
        assert_eq!(
            kind(dir.create_dir(&bad, 0o700)),
            Some(io::ErrorKind::InvalidInput),
            "{bad:?}"
        );
        assert_eq!(
            kind(dir.write_atomic(&bad, b"", None, |_| Ok(())).map(|_| ())),
            Some(io::ErrorKind::InvalidInput),
            "{bad:?}"
        );
    }
}

// create_dir ==========================================================================================================

#[cfg(unix)]
#[skuld::test]
fn create_dir_makes_the_directory_with_the_mode_asked_and_opens_it() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    let made = dir.create_dir(&name("new"), 0o700).unwrap();

    let found = std::fs::symlink_metadata(tmp.path().join("new")).unwrap();
    assert!(found.is_dir());
    assert_eq!(found.mode() & 0o777, 0o700);
    assert_eq!(Some(FileId::of(made.file()).unwrap()), dir.id_of(&name("new")).unwrap());
}

#[cfg(unix)]
#[skuld::test]
fn create_dir_takes_nothing_that_is_at_the_name() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    std::fs::create_dir(tmp.path().join("folder")).unwrap();
    std::fs::write(tmp.path().join("file"), b"x").unwrap();
    plant_link(&tmp.path().join("folder"), &tmp.path().join("link"));
    plant_link(&tmp.path().join("nowhere"), &tmp.path().join("dangling"));
    let as_found = |taken: &str| {
        let meta = std::fs::symlink_metadata(tmp.path().join(taken)).unwrap();
        (meta.ino(), meta.mode(), meta.uid())
    };

    for taken in ["folder", "file", "link", "dangling"] {
        let before = as_found(taken);

        let made = dir.create_dir(&name(taken), 0o700);

        assert_eq!(kind(made), Some(io::ErrorKind::AlreadyExists), "{taken}");
        assert_eq!(as_found(taken), before, "{taken}");
    }
    assert!(!tmp.path().join("nowhere").exists(), "made through a link");
}

// write_atomic ========================================================================================================

#[skuld::test]
fn write_atomic_creates_and_then_replaces_the_file_and_leaves_no_temp() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    dir.write_atomic(&name("state.json"), b"first", None, |_| Ok(()))
        .unwrap();
    assert_eq!(std::fs::read(tmp.path().join("state.json")).unwrap(), b"first");
    dir.write_atomic(&name("state.json"), b"second", None, |_| Ok(()))
        .unwrap();

    assert_eq!(std::fs::read(tmp.path().join("state.json")).unwrap(), b"second");
    assert_eq!(names(tmp.path()), vec![name("state.json")]);
}

#[skuld::test]
fn write_atomic_runs_protect_on_the_temp_before_the_rename_and_a_failure_leaves_the_old_file() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    dir.write_atomic(&name("state.json"), b"old", None, |_| Ok(())).unwrap();
    let mut seen_name = None;

    let err = dir
        .write_atomic(&name("state.json"), b"new", None, |temp| {
            seen_name = Some(FileId::of(temp).unwrap());
            assert_eq!(std::fs::read(tmp.path().join("state.json")).unwrap(), b"old");
            Err(io::Error::other("protect failed"))
        })
        .expect_err("a failing protect fails the write");

    assert_eq!(err.to_string(), "protect failed");
    assert!(seen_name.is_some());
    assert_eq!(std::fs::read(tmp.path().join("state.json")).unwrap(), b"old");
    assert_eq!(
        names(tmp.path()),
        vec![name("state.json")],
        "the temp file was left behind"
    );
}

#[skuld::test]
fn write_atomic_does_not_follow_a_symlink_at_the_final_name() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let victim = tmp.path().join("victim");
    std::fs::write(&victim, b"keep").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&victim, tmp.path().join("state.json")).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(&victim, tmp.path().join("state.json")).unwrap();

    dir.write_atomic(&name("state.json"), b"new", None, |_| Ok(())).unwrap();

    assert_eq!(std::fs::read(&victim).unwrap(), b"keep", "wrote through the symlink");
    assert_eq!(std::fs::read(tmp.path().join("state.json")).unwrap(), b"new");
    assert!(!std::fs::symlink_metadata(tmp.path().join("state.json"))
        .unwrap()
        .is_symlink());
}

#[skuld::test]
fn write_atomic_replaces_a_hard_link_by_name_and_leaves_the_other_name_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let victim = tmp.path().join("victim");
    std::fs::write(&victim, b"keep").unwrap();
    std::fs::hard_link(&victim, tmp.path().join("state.json")).unwrap();

    dir.write_atomic(&name("state.json"), b"new", None, |_| Ok(())).unwrap();

    assert_eq!(std::fs::read(&victim).unwrap(), b"keep", "wrote through the hard link");
    assert_eq!(std::fs::read(tmp.path().join("state.json")).unwrap(), b"new");
}

// read_vouched ========================================================================================================

/// The whole file `file` in `dir`, read the way a privileged state reader opens its folder.
fn read_vouched(dir: &Path, file: &OsStr) -> io::Result<Vec<u8>> {
    ReadDir::open(dir)?.read_vouched(file)
}

#[skuld::test]
fn read_vouched_returns_the_bytes_of_the_file() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("bridge-x.json"), b"{\"a\":1}").unwrap();

    assert_eq!(read_vouched(tmp.path(), &name("bridge-x.json")).unwrap(), b"{\"a\":1}");
}

#[skuld::test]
fn read_vouched_answers_not_found_for_a_missing_file_and_for_a_missing_directory() {
    let tmp = tempfile::tempdir().unwrap();

    assert_eq!(
        kind(read_vouched(tmp.path(), &name("absent.json"))),
        Some(io::ErrorKind::NotFound)
    );
    assert_eq!(
        kind(read_vouched(&tmp.path().join("no-such-dir"), &name("x.json"))),
        Some(io::ErrorKind::NotFound)
    );
}

#[skuld::test]
fn read_vouched_does_not_read_through_a_symlink_at_the_name() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    std::fs::create_dir(&state).unwrap();
    // A file that exists and is readable: what a link to it must not be read as.
    let target = tmp.path().join("theirs.json");
    std::fs::write(&target, b"{\"theirs\":true}").unwrap();
    plant_file_symlink(&target, &state.join("bridge-x.json"));

    let err = read_vouched(&state, &name("bridge-x.json")).unwrap_err();

    assert_eq!(Refusal::from_error(&err), Some(&Refusal::Symlink), "{err:?}");
}

#[skuld::test]
fn read_vouched_does_not_read_through_a_link_in_the_directory_path_that_the_rule_refuses() {
    let tmp = tempfile::tempdir().unwrap();
    // The user's link to a folder the system owns.
    let state = tmp.path().join("state");
    plant_link(SystemScratch::new().root(), &state);

    let err = read_vouched(&state, &name("bridge-x.json")).unwrap_err();

    assert_eq!(Refusal::from_error(&err), Some(&Refusal::Symlink));
}

#[cfg(unix)]
#[skuld::test]
fn read_vouched_refuses_a_fifo_at_the_name_and_does_not_block() {
    use std::os::unix::ffi::OsStrExt;
    let tmp = tempfile::tempdir().unwrap();
    let fifo = std::ffi::CString::new(tmp.path().join("bridge-x.json").as_os_str().as_bytes()).unwrap();
    // SAFETY: `fifo` is a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

    let err = read_vouched(tmp.path(), &name("bridge-x.json")).unwrap_err();

    assert_eq!(Refusal::from_error(&err), Some(&Refusal::NotRegular));
}

#[skuld::test]
fn open_regular_reads_a_file_and_refuses_a_folder_and_a_device() {
    use std::io::Read;

    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("file");
    std::fs::write(&file, b"content").unwrap();
    let mut read = Vec::new();
    open_regular(&file).unwrap().read_to_end(&mut read).unwrap();
    assert_eq!(read, b"content");

    let device = Path::new(if cfg!(windows) { r"\\.\NUL" } else { "/dev/zero" });
    for path in [tmp.path(), device] {
        assert!(open_regular(path).is_err(), "{path:?}");
    }
}

/// `Metadata::is_file` is true of a pipe.
#[cfg(windows)]
#[skuld::test]
fn open_regular_refuses_a_named_pipe() {
    let pipe = format!(r"\\.\pipe\hole-open-regular-test-{}", std::process::id());
    let rt = tokio::runtime::Runtime::new().unwrap();
    let _entered = rt.enter();
    let _server = tokio::net::windows::named_pipe::ServerOptions::new()
        .first_pipe_instance(true)
        .create(&pipe)
        .unwrap();

    let err = open_regular(Path::new(&pipe)).unwrap_err();

    assert_eq!(Refusal::from_error(&err), Some(&Refusal::NotRegular), "{err}");
}

/// Opening a FIFO to read waits for a writer. The first call has one and the second does not, and both return.
#[cfg(unix)]
#[skuld::test]
fn open_regular_refuses_a_fifo_and_does_not_wait_for_it() {
    use std::os::unix::ffi::OsStrExt;
    let tmp = tempfile::tempdir().unwrap();
    let fifo = tmp.path().join("fifo");
    let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c_path` is a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);

    // Open for both ends, which waits for nobody.
    let writer = std::fs::OpenOptions::new().read(true).write(true).open(&fifo).unwrap();
    let err = open_regular(&fifo).unwrap_err();
    assert_eq!(Refusal::from_error(&err), Some(&Refusal::NotRegular), "{err}");

    drop(writer);
    let err = open_regular(&fifo).unwrap_err();
    assert_eq!(Refusal::from_error(&err), Some(&Refusal::NotRegular), "{err}");
}

// A test cannot make a file the system owns without being the system, so each case below is stated for any runner: the
// files a test makes belong to whoever runs it, and the system's are refused a second name.

#[skuld::test]
fn read_vouched_reads_a_second_name_for_a_file_unless_the_runner_is_the_system() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("victim"), b"theirs").unwrap();
    std::fs::hard_link(tmp.path().join("victim"), tmp.path().join("bridge-x.json")).unwrap();

    let read = read_vouched(tmp.path(), &name("bridge-x.json"));

    match super::testing::runner_is_the_system() {
        true => {
            let err = read.expect_err("the system never made a file with two names");
            assert_eq!(Refusal::from_error(&err), Some(&Refusal::SecondName), "{err:?}");
        }
        false => assert_eq!(read.unwrap(), b"theirs"),
    }
}

/// The app run once "as administrator" makes the account's folder as Administrators, and the person's own files are
/// in it.
#[skuld::test]
fn read_vouched_reads_the_runners_own_file_in_a_folder_of_the_systems() {
    let scratch = SystemScratch::new();
    let file = tempfile::NamedTempFile::new_in(scratch.root()).unwrap();
    std::fs::write(file.path(), b"mine").unwrap();

    let read = read_vouched(scratch.root(), file.path().file_name().unwrap());

    assert_eq!(read.unwrap(), b"mine");
}

// What an open refuses to hold ----------------------------------------------------------------------------------------

#[skuld::test]
fn only_a_read_an_execute_and_an_append_look_at_what_they_opened() {
    let looked = |how: OpenFile| {
        let calls = std::cell::Cell::new(0);
        let refusal = how
            .refusal_of(|| {
                calls.set(calls.get() + 1);
                Ok(EntryKind::File)
            })
            .unwrap();
        assert_eq!(refusal, None, "a regular file is never refused");
        calls.get()
    };

    assert_eq!(looked(OpenFile::Read), 1);
    #[cfg(windows)]
    assert_eq!(looked(OpenFile::Execute), 1);
    assert_eq!(looked(OpenFile::Append), 1);
    assert_eq!(looked(OpenFile::Existing), 0);
    assert_eq!(looked(OpenFile::CreateNew { mode: 0o600 }), 0);
    assert_eq!(looked(create_append()), 0);
}

#[skuld::test]
fn a_failed_look_fails_only_the_opens_that_look() {
    let failing = || Err(io::Error::new(io::ErrorKind::TimedOut, "the look timed out"));
    let passed_through = |err: io::Error| {
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err:?}");
        assert_eq!(
            err.to_string(),
            "the look timed out",
            "not the look's own error: {err:?}"
        );
        assert_eq!(
            Refusal::from_error(&err),
            None,
            "a failed look is not a refusal: {err:?}"
        );
    };

    passed_through(OpenFile::Read.refusal_of(failing).unwrap_err());
    #[cfg(windows)]
    passed_through(OpenFile::Execute.refusal_of(failing).unwrap_err());
    passed_through(OpenFile::Append.refusal_of(failing).unwrap_err());
    assert_eq!(OpenFile::Existing.refusal_of(failing).unwrap(), None);
    assert_eq!(OpenFile::CreateNew { mode: 0o600 }.refusal_of(failing).unwrap(), None);
    assert_eq!(create_append().refusal_of(failing).unwrap(), None);
}

#[skuld::test]
fn a_child_is_opened_itself_and_from_the_folder_it_was_asked_of() {
    let tmp = tempfile::tempdir().unwrap();
    let [root, moved, other] = ["root", "moved", "other"].map(|name| tmp.path().join(name));
    for folder in [&root, &other] {
        std::fs::create_dir_all(folder.join("child")).unwrap();
    }
    std::fs::write(root.join("child").join("mine"), "").unwrap();
    std::fs::write(root.join("file"), "").unwrap();
    plant_link(&other, &root.join("link"));
    let above = Dir::open(&root, false, None).unwrap();
    // The path leads elsewhere by now.
    std::fs::rename(&root, &moved).unwrap();
    plant_link(&other, &root);

    let child = |name: &str| above.child(OsStr::new(name)).unwrap();
    let Child::Directory(found) = child("child") else {
        panic!("the folder is there");
    };
    assert_eq!(found.reader().unwrap().names().unwrap(), ["mine"]);
    assert!(matches!(child("link"), Child::Link));
    assert!(matches!(child("file"), Child::NotADirectory));
    assert!(matches!(child("nothing"), Child::Missing));
}

/// `O_NOFOLLOW` already refuses a symlink at the open, so only a variant that refuses another kind is looked at.
#[cfg(unix)]
#[skuld::test]
fn only_a_read_looks_at_a_file_a_nofollow_open_holds() {
    assert!(OpenFile::Read.looks_after_a_nofollow_open());
    assert!(!OpenFile::Append.looks_after_a_nofollow_open());
    assert!(!OpenFile::Existing.looks_after_a_nofollow_open());
    assert!(!OpenFile::CreateNew { mode: 0o600 }.looks_after_a_nofollow_open());
    assert!(!create_append().looks_after_a_nofollow_open());
}

// open_file: CreateAppend and Append ----------------------------------------------------------------------------------

const LOG: &str = "log";

fn create_append() -> OpenFile {
    OpenFile::CreateAppend { mode: 0o644 }
}

#[skuld::test]
fn append_adds_to_the_end_of_a_file_without_truncating() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    let mut first = dir.open_file(&name(LOG), create_append()).unwrap();
    first.write_all(b"one\n").unwrap();
    drop(first);
    let mut second = dir.open_file(&name(LOG), OpenFile::Append).unwrap();
    second.write_all(b"two\n").unwrap();

    assert_eq!(std::fs::read(tmp.path().join(LOG)).unwrap(), b"one\ntwo\n");
}

#[skuld::test]
fn append_does_not_create_a_file() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    assert_eq!(
        kind(dir.open_file(&name(LOG), OpenFile::Append)),
        Some(io::ErrorKind::NotFound)
    );
    assert!(names(tmp.path()).is_empty());
}

#[skuld::test]
fn create_append_creates_only_a_free_name() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    std::fs::write(tmp.path().join(LOG), b"theirs").unwrap();

    assert_eq!(
        kind(dir.open_file(&name(LOG), create_append())),
        Some(io::ErrorKind::AlreadyExists)
    );
    assert_eq!(std::fs::read(tmp.path().join(LOG)).unwrap(), b"theirs");
}

#[skuld::test]
fn append_does_not_follow_a_symlink_at_the_name() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let target = tmp.path().join("secret");
    std::fs::write(&target, b"theirs").unwrap();
    plant_file_symlink(&target, &tmp.path().join(LOG));

    let err = dir.open_file(&name(LOG), OpenFile::Append).unwrap_err();
    assert_eq!(Refusal::from_error(&err), Some(&Refusal::Symlink), "{err:?}");
    assert!(dir.open_file(&name(LOG), create_append()).is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"theirs");
}

#[cfg(unix)]
#[skuld::test]
fn append_to_a_fifo_with_no_reader_fails_and_does_not_wait_for_one() {
    use std::os::unix::ffi::OsStrExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let fifo = std::ffi::CString::new(tmp.path().join(LOG).as_os_str().as_bytes()).unwrap();
    // SAFETY: `fifo` is a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

    assert!(dir.open_file(&name(LOG), OpenFile::Append).is_err());
}

#[skuld::test]
fn an_appended_file_can_be_renamed_by_anyone_who_shares_delete() {
    // The log writer keeps its file open while a reader or a scanner looks at it.
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let mut open = dir.open_file(&name(LOG), create_append()).unwrap();
    open.write_all(b"x").unwrap();

    std::fs::rename(tmp.path().join(LOG), tmp.path().join("log.1")).unwrap();

    assert_eq!(std::fs::read(tmp.path().join("log.1")).unwrap(), b"x");
}

// append_own_file =====================================================================================================
//
// A privileged log writer in a folder a user may own: whatever sits at the log's name is written to only if it is
// the owner's file. Anything else (another name of someone else's file, a link, a FIFO) is replaced by a fresh file
// and left as it was.

/// The owner the writer is told to expect: not this process, so that a file this process made is not it.
#[cfg(unix)]
fn another_owner() -> Option<(u32, u32)> {
    // SAFETY: geteuid and getegid take no arguments and cannot fail.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    Some((uid + 1, gid + 1))
}

#[cfg(windows)]
fn another_owner() -> Option<(u32, u32)> {
    None
}

/// This process: the owner of every file it makes.
#[cfg(unix)]
fn this_owner() -> Option<(u32, u32)> {
    // SAFETY: geteuid and getegid take no arguments and cannot fail.
    Some(unsafe { (libc::geteuid(), libc::getegid()) })
}

fn append_line(dir: &Dir, owner: Option<(u32, u32)>, line: &str) -> io::Result<()> {
    dir.append_own_file(&name(LOG), 0o644, owner)?
        .write_all(line.as_bytes())
}

#[skuld::test]
fn a_log_that_is_not_there_is_created_and_the_next_open_continues_it() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    append_line(&dir, None, "one\n").unwrap();
    append_line(&dir, None, "two\n").unwrap();

    assert_eq!(std::fs::read(tmp.path().join(LOG)).unwrap(), b"one\ntwo\n");
}

#[cfg(unix)]
#[skuld::test]
fn a_log_the_owner_owns_is_continued() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    std::fs::write(tmp.path().join(LOG), b"before\n").unwrap();

    append_line(&dir, this_owner(), "after\n").unwrap();

    assert_eq!(std::fs::read(tmp.path().join(LOG)).unwrap(), b"before\nafter\n");
}

#[skuld::test]
fn another_name_of_a_file_is_replaced_and_the_file_is_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let victim = tmp.path().join("victim");
    std::fs::write(&victim, b"theirs\n").unwrap();
    let before = std::fs::metadata(&victim).unwrap();
    std::fs::hard_link(&victim, tmp.path().join(LOG)).unwrap();

    append_line(&dir, another_owner(), "log\n").unwrap();

    assert_eq!(std::fs::read(&victim).unwrap(), b"theirs\n");
    let after = std::fs::metadata(&victim).unwrap();
    assert_eq!(after.permissions(), before.permissions());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!((after.uid(), after.mode()), (before.uid(), before.mode()));
    }
    assert_eq!(std::fs::read(tmp.path().join(LOG)).unwrap(), b"log\n");
}

#[cfg(unix)]
#[skuld::test]
fn another_name_of_the_owners_own_file_is_replaced_and_the_file_is_left_alone() {
    // The owner's file, not a stranger's: a name the user planted for it must still not make the writer change it.
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let victim = tmp.path().join("victim");
    std::fs::write(&victim, b"theirs\n").unwrap();
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o640)).unwrap();
    let before = std::fs::metadata(&victim).unwrap();
    std::fs::hard_link(&victim, tmp.path().join(LOG)).unwrap();

    append_line(&dir, this_owner(), "log\n").unwrap();

    assert_eq!(std::fs::read(&victim).unwrap(), b"theirs\n");
    let after = std::fs::metadata(&victim).unwrap();
    assert_eq!(
        (after.uid(), after.mode(), after.nlink()),
        (before.uid(), before.mode(), 1)
    );
    assert_eq!(std::fs::read(tmp.path().join(LOG)).unwrap(), b"log\n");
}

#[skuld::test]
fn a_symlink_at_the_name_is_replaced_and_what_it_points_at_is_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let target = tmp.path().join("secret");
    std::fs::write(&target, b"theirs\n").unwrap();
    plant_file_symlink(&target, &tmp.path().join(LOG));

    append_line(&dir, another_owner(), "log\n").unwrap();

    assert_eq!(std::fs::read(&target).unwrap(), b"theirs\n");
    assert_eq!(std::fs::read(tmp.path().join(LOG)).unwrap(), b"log\n");
    assert!(!std::fs::symlink_metadata(tmp.path().join(LOG))
        .unwrap()
        .file_type()
        .is_symlink());
}

#[cfg(unix)]
#[skuld::test]
fn a_fifo_at_the_name_is_replaced_and_does_not_block_the_open() {
    use std::os::unix::ffi::OsStrExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let fifo = std::ffi::CString::new(tmp.path().join(LOG).as_os_str().as_bytes()).unwrap();
    // SAFETY: `fifo` is a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

    append_line(&dir, None, "log\n").unwrap();

    assert_eq!(std::fs::read(tmp.path().join(LOG)).unwrap(), b"log\n");
}

#[skuld::test]
fn a_directory_at_the_name_is_an_error_and_is_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    std::fs::create_dir(tmp.path().join(LOG)).unwrap();

    assert!(append_line(&dir, None, "log\n").is_err());
    assert!(tmp.path().join(LOG).is_dir());
}

#[cfg(unix)]
#[skuld::test]
fn a_continued_log_keeps_its_mode() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    append_line(&dir, this_owner(), "one\n").unwrap();
    std::fs::set_permissions(tmp.path().join(LOG), std::fs::Permissions::from_mode(0o640)).unwrap();

    append_line(&dir, this_owner(), "two\n").unwrap();

    let mode = std::fs::metadata(tmp.path().join(LOG)).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o640, "an existing file's mode is not set again");
}

/// Runs `append_own_file` over a regular file at the log's name that `swap` replaces just before the open.
fn append_while_the_name_changes(dir: &Dir, swap: impl FnOnce()) -> io::Result<()> {
    let mut swap = Some(swap);
    dir.append_own_file_with(&name(LOG), 0o644, None, || {
        if let Some(swap) = swap.take() {
            swap();
        }
    })?
    .write_all(
        b"log
",
    )
}

#[skuld::test]
fn a_name_that_becomes_a_symlink_while_it_is_opened_is_replaced_and_what_it_points_at_is_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let target = tmp.path().join("secret");
    std::fs::write(
        &target, b"theirs
",
    )
    .unwrap();
    std::fs::write(
        tmp.path().join(LOG),
        b"before
",
    )
    .unwrap();

    append_while_the_name_changes(&dir, || {
        std::fs::remove_file(tmp.path().join(LOG)).unwrap();
        plant_file_symlink(&target, &tmp.path().join(LOG));
    })
    .unwrap();

    assert_eq!(
        std::fs::read(&target).unwrap(),
        b"theirs
"
    );
    assert_eq!(
        std::fs::read(tmp.path().join(LOG)).unwrap(),
        b"log
"
    );
}

#[cfg(unix)]
#[skuld::test]
fn a_name_that_becomes_a_fifo_while_it_is_opened_is_replaced() {
    use std::os::unix::ffi::OsStrExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    std::fs::write(
        tmp.path().join(LOG),
        b"before
",
    )
    .unwrap();

    append_while_the_name_changes(&dir, || {
        std::fs::remove_file(tmp.path().join(LOG)).unwrap();
        let fifo = std::ffi::CString::new(tmp.path().join(LOG).as_os_str().as_bytes()).unwrap();
        // SAFETY: `fifo` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    })
    .unwrap();

    assert_eq!(
        std::fs::read(tmp.path().join(LOG)).unwrap(),
        b"log
"
    );
}

#[skuld::test]
fn a_name_that_becomes_a_directory_while_it_is_opened_is_an_error_and_is_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    std::fs::write(
        tmp.path().join(LOG),
        b"before
",
    )
    .unwrap();

    let result = append_while_the_name_changes(&dir, || {
        std::fs::remove_file(tmp.path().join(LOG)).unwrap();
        std::fs::create_dir(tmp.path().join(LOG)).unwrap();
    });

    assert!(result.is_err());
    assert!(tmp.path().join(LOG).is_dir());
}

// link / rename / rename_noreplace / sync =============================================================================

#[skuld::test]
fn link_gives_the_file_a_second_name_and_never_replaces_one() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    std::fs::write(tmp.path().join("a"), b"a").unwrap();
    std::fs::write(tmp.path().join("taken"), b"theirs").unwrap();

    dir.link(&name("a"), &name("b")).unwrap();
    let refused = dir.link(&name("a"), &name("taken"));

    assert_eq!(dir.id_of(&name("a")).unwrap(), dir.id_of(&name("b")).unwrap());
    assert_eq!(kind(refused), Some(io::ErrorKind::AlreadyExists));
    assert_eq!(std::fs::read(tmp.path().join("taken")).unwrap(), b"theirs");
    assert_eq!(
        kind(dir.link(&name("absent"), &name("c"))),
        Some(io::ErrorKind::NotFound)
    );
}

#[skuld::test]
fn rename_moves_a_file_over_the_name_it_is_given_and_by_name_only() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    std::fs::write(tmp.path().join("active"), b"new").unwrap();
    std::fs::write(tmp.path().join("old"), b"old").unwrap();

    dir.rename(&name("active"), &name("old")).unwrap();

    assert_eq!(names(tmp.path()), vec![name("old")]);
    assert_eq!(std::fs::read(tmp.path().join("old")).unwrap(), b"new");
    assert_eq!(
        kind(dir.rename(&name("absent"), &name("x"))),
        Some(io::ErrorKind::NotFound)
    );
}

#[skuld::test]
fn rename_noreplace_moves_to_a_free_name_and_never_replaces() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    std::fs::write(tmp.path().join("from"), b"from").unwrap();
    std::fs::write(tmp.path().join("taken"), b"theirs").unwrap();

    dir.rename_noreplace(&name("from"), &name("free")).unwrap();
    std::fs::write(tmp.path().join("from"), b"from").unwrap();
    let refused = dir.rename_noreplace(&name("from"), &name("taken"));

    assert_eq!(std::fs::read(tmp.path().join("free")).unwrap(), b"from");
    assert_eq!(kind(refused), Some(io::ErrorKind::AlreadyExists));
    assert_eq!(std::fs::read(tmp.path().join("from")).unwrap(), b"from");
    assert_eq!(std::fs::read(tmp.path().join("taken")).unwrap(), b"theirs");
    assert_eq!(
        kind(dir.rename_noreplace(&name("absent"), &name("y"))),
        Some(io::ErrorKind::NotFound)
    );
}

#[skuld::test]
fn rename_to_free_takes_the_first_free_name_and_replaces_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    std::fs::write(tmp.path().join("from"), b"from").unwrap();
    std::fs::write(tmp.path().join("aside1"), b"theirs").unwrap();
    let aside = |n| name(&format!("aside{n}"));

    assert_eq!(dir.rename_to_free(&name("from"), aside).unwrap(), Some(name("aside2")));

    assert_eq!(std::fs::read(tmp.path().join("aside1")).unwrap(), b"theirs");
    assert_eq!(std::fs::read(tmp.path().join("aside2")).unwrap(), b"from");
    assert_eq!(dir.rename_to_free(&name("from"), aside).unwrap(), None);
}

#[skuld::test]
fn sync_flushes_a_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    // A volume with no directory flush answers an error the caller reads; the temp dir is on one that has it.
    dir.sync().unwrap();
}

// stage ===============================================================================================================

#[skuld::test]
fn a_staged_file_is_invisible_under_its_name_until_published() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    dir.write_atomic(&name("state.json"), b"old", None, |_| Ok(())).unwrap();

    let staged = dir.stage(&name("state.json"), b"new", None, |_| Ok(())).unwrap();
    assert_eq!(std::fs::read(tmp.path().join("state.json")).unwrap(), b"old");

    staged.publish().unwrap();
    assert_eq!(std::fs::read(tmp.path().join("state.json")).unwrap(), b"new");
    assert_eq!(names(tmp.path()), vec![name("state.json")]);
}

#[skuld::test]
fn a_staged_file_that_is_dropped_leaves_nothing_and_the_old_file_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    dir.write_atomic(&name("state.json"), b"old", None, |_| Ok(())).unwrap();

    drop(dir.stage(&name("state.json"), b"new", None, |_| Ok(())).unwrap());

    assert_eq!(names(tmp.path()), vec![name("state.json")]);
    assert_eq!(std::fs::read(tmp.path().join("state.json")).unwrap(), b"old");
}

#[skuld::test]
fn claiming_publishes_a_free_name_and_loses_to_a_taken_one() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    dir.stage(&name("marker"), b"first", None, |_| Ok(()))
        .unwrap()
        .claim()
        .unwrap();
    let lost = dir.stage(&name("marker"), b"second", None, |_| Ok(())).unwrap().claim();

    assert_eq!(kind(lost), Some(io::ErrorKind::AlreadyExists));
    assert_eq!(std::fs::read(tmp.path().join("marker")).unwrap(), b"first");
    assert_eq!(names(tmp.path()), vec![name("marker")], "no temp left behind");
}

/// A reader that runs the instant a claim lands must find the file under one name: a vouched read refuses a
/// system-owned file that has a second one.
#[skuld::test]
fn a_claim_never_gives_the_file_a_second_name() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let mut seen = None;

    dir.stage(&name("marker"), b"first", None, |_| Ok(()))
        .unwrap()
        .claim_with(|| seen = Some(names(tmp.path())))
        .unwrap();

    assert_eq!(seen, Some(vec![name("marker")]));
}

#[skuld::test]
fn a_failed_protect_leaves_no_staged_file() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    let err = dir
        .stage(&name("state.json"), b"x", None, |_| Err(io::Error::other("no")))
        .err()
        .unwrap();

    assert_eq!(err.kind(), io::ErrorKind::Other);
    assert!(names(tmp.path()).is_empty());
}

/// The temp file's name is taken by something `unlink` does not remove (a directory), as a user can arrange.
#[skuld::test]
fn a_temp_file_that_cannot_be_removed_is_logged_with_its_name() {
    let writer = garter::test_utils::WaitableWriter::new();
    let _guard = garter::tracing_test::set_default_in_current_thread(
        tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_ansi(false)
            .finish(),
    );
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let mut staged = dir.stage(&name("state.json"), b"new", None, |_| Ok(())).unwrap();
    // Closed first: Windows does not delete a name while a handle that does not share delete is open.
    drop(staged.temp.take());
    let temp_name = staged.temp_name.clone();
    dir.unlink(&temp_name).unwrap();
    std::fs::create_dir(tmp.path().join(&temp_name)).unwrap();
    std::fs::write(tmp.path().join(&temp_name).join("keep"), b"").unwrap();

    drop(staged);

    let log = writer.snapshot();
    assert!(log.contains(temp_name.to_string_lossy().as_ref()), "{log}");
    assert!(!log.contains(tmp.path().to_string_lossy().as_ref()), "a path: {log}");
}

#[skuld::test]
fn a_temp_file_that_is_already_gone_is_not_logged() {
    let writer = garter::test_utils::WaitableWriter::new();
    let _guard = garter::tracing_test::set_default_in_current_thread(
        tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_ansi(false)
            .finish(),
    );
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let mut staged = dir.stage(&name("state.json"), b"new", None, |_| Ok(())).unwrap();
    drop(staged.temp.take());
    dir.unlink(&staged.temp_name.clone()).unwrap();

    drop(staged);

    assert_eq!(writer.snapshot(), "");
}

#[skuld::test]
fn link_and_rename_work_for_a_name_of_every_length() {
    // Windows reads the new name out of a buffer sized by its length; a short name is the edge.
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    std::fs::write(tmp.path().join("source"), b"x").unwrap();

    for len in 1..=40 {
        let target = "n".repeat(len);
        dir.link(&name("source"), &name(&target)).unwrap();
        assert_eq!(
            std::fs::read(tmp.path().join(&target)).unwrap(),
            b"x",
            "link, length {len}"
        );

        let moved = "m".repeat(len);
        dir.rename(&name(&target), &name(&moved)).unwrap();
        assert!(!tmp.path().join(&target).exists(), "rename, length {len}");
        assert_eq!(
            std::fs::read(tmp.path().join(&moved)).unwrap(),
            b"x",
            "rename, length {len}"
        );

        dir.rename_noreplace(&name(&moved), &name(&target)).unwrap();
        assert_eq!(
            std::fs::read(tmp.path().join(&target)).unwrap(),
            b"x",
            "noreplace, length {len}"
        );
        dir.unlink(&name(&target)).unwrap();
    }
}

#[skuld::test]
fn unlink_refuses_a_directory_and_leaves_it() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    std::fs::create_dir(tmp.path().join("sub")).unwrap();

    let err = dir.unlink(&name("sub")).unwrap_err();

    assert!(err.kind() != io::ErrorKind::NotFound, "{err:?}");
    assert!(tmp.path().join("sub").is_dir());
}

#[cfg(unix)]
#[skuld::test]
fn remove_tree_removes_a_folder_with_everything_below_it_and_nothing_a_link_points_at() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let outside = tmp.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("keep"), b"theirs").unwrap();
    let tree = tmp.path().join("tree");
    std::fs::create_dir_all(tree.join("a").join("b")).unwrap();
    std::fs::write(tree.join("top"), b"x").unwrap();
    std::fs::write(tree.join("a").join("b").join("deep"), b"x").unwrap();
    plant_link(&outside, &tree.join("a").join("link"));

    dir.remove_tree(&name("tree")).unwrap();

    assert!(std::fs::symlink_metadata(&tree).is_err());
    assert_eq!(std::fs::read(outside.join("keep")).unwrap(), b"theirs");
}

#[cfg(unix)]
#[skuld::test]
fn remove_tree_of_a_file_or_a_link_is_an_unlink_and_of_nothing_does_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let outside = tmp.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(tmp.path().join("file"), b"x").unwrap();
    plant_link(&outside, &tmp.path().join("link"));

    dir.remove_tree(&name("file")).unwrap();
    dir.remove_tree(&name("link")).unwrap();

    dir.remove_tree(&name("absent")).unwrap();
    assert_eq!(names(tmp.path()), [name("outside")]);
    assert_eq!(kind(dir.remove_tree(&name("a/b"))), Some(io::ErrorKind::InvalidInput));
}

#[skuld::test]
fn unlink_frees_the_name_at_once_even_while_a_reader_holds_the_file() {
    // A reader that shares delete, as `std` opens: on Windows a delete that waits for the last handle leaves
    // the name unusable, and a new file cannot take it.
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    std::fs::write(tmp.path().join("state.json"), b"old").unwrap();
    let reader = std::fs::File::open(tmp.path().join("state.json")).unwrap();

    dir.unlink(&name("state.json")).unwrap();
    let recreated = dir.open_file(&name("state.json"), OpenFile::CreateNew { mode: 0o600 });

    assert!(recreated.is_ok(), "the name is still taken: {:?}", recreated.err());
    drop(reader);
}

// Temp files a stage left =============================================================================================

#[skuld::test]
fn the_temp_of_a_stage_is_a_temp_of_its_name_and_of_no_other() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    let staged = dir.stage(&name("state.json"), b"new", None, |_| Ok(())).unwrap();
    let listed = names(tmp.path());
    drop(staged);

    assert_eq!(listed.len(), 1, "{listed:?}");
    assert!(is_temp_of(&listed[0], &name("state.json")), "{listed:?}");
    assert!(!is_temp_of(&listed[0], &name("state")), "{listed:?}");
}

#[skuld::test]
fn only_a_name_shaped_like_a_stages_temp_is_a_temp_of_the_name() {
    for (candidate, is_temp) in [
        (".state.json.4242.0.tmp", true),
        (".state.json.1.123456789.tmp", true),
        ("state.json", false),
        ("state.json.4242.0.tmp", false),
        (".state.json.tmp", false),
        (".state.json.4242.tmp", false),
        (".state.json.4242.0.1.tmp", false),
        (".state.json.x.0.tmp", false),
        (".state.json.4242..tmp", false),
        (".state.json.4242.0.tmp.bak", false),
        (".other.json.4242.0.tmp", false),
        (".state.json.other.4242.0.tmp", false),
    ] {
        assert_eq!(
            is_temp_of(&name(candidate), &name("state.json")),
            is_temp,
            "{candidate}"
        );
    }
}

#[skuld::test]
fn removing_the_temps_of_a_name_leaves_the_name_and_everything_else() {
    let tmp = tempfile::tempdir().unwrap();
    for left in [
        "state.json",
        ".state.json.4242.0.tmp",
        ".state.json.4243.7.tmp",
        ".other.json.4242.0.tmp",
        ".state.json.x.0.tmp",
    ] {
        std::fs::write(tmp.path().join(left), b"x").unwrap();
    }
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    dir.remove_temps_of(&name("state.json")).unwrap();

    assert_eq!(
        names(tmp.path()),
        vec![
            name(".other.json.4242.0.tmp"),
            name(".state.json.x.0.tmp"),
            name("state.json")
        ]
    );
}

#[cfg(unix)]
#[skuld::test]
fn a_link_shaped_like_a_temp_is_removed_as_itself() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("target");
    std::fs::write(&target, b"not a temp").unwrap();
    let held = tmp.path().join("held");
    std::fs::create_dir(&held).unwrap();
    std::os::unix::fs::symlink(&target, held.join(".state.json.1.0.tmp")).unwrap();
    let dir = Dir::open(&held, false, None).unwrap();

    dir.remove_temps_of(&name("state.json")).unwrap();

    assert!(names(&held).is_empty());
    assert_eq!(std::fs::read(&target).unwrap(), b"not a temp");
}

// A file replaced under a reader ======================================================================================

#[cfg(unix)]
fn links_of(file: &std::fs::File) -> u64 {
    use std::os::unix::fs::MetadataExt;
    file.metadata().unwrap().nlink()
}

#[cfg(windows)]
fn links_of(file: &std::fs::File) -> u64 {
    u64::from(platform::info(file).unwrap().nNumberOfLinks)
}

#[skuld::test]
fn a_file_replaced_after_it_was_opened_is_read_whole_and_vouched_for() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("name"), b"old").unwrap();
    std::fs::write(tmp.path().join("next"), b"new").unwrap();
    let dir = Dir::open(tmp.path(), false, None).unwrap();
    let old = platform::open_file(&dir.file, "name".as_ref(), OpenFile::Read).unwrap();

    dir.rename("next".as_ref(), "name".as_ref()).unwrap();

    // The old file keeps its bytes and has no name left. `trail_tests` pins that the privileged branch of the vouch
    // reads a file with no name, so a runner of any privilege reaches it through this count.
    assert_eq!(platform::read_to_end(old.try_clone().unwrap()).unwrap(), b"old");
    assert_eq!(links_of(&old), 0);
    platform::vouch_for(&dir.file, &old, &platform::caller().unwrap()).unwrap();
    assert_eq!(dir.reader().unwrap().read_vouched("name".as_ref()).unwrap(), b"new");
}
