use std::fs::Permissions;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The test's own ids.
pub(super) const OWNER: super::Owner = None;

pub(crate) fn let_others_in(path: &Path) {
    chmod(path, 0o775);
}

/// Ways to keep the folder's owner from adding a file to it.
pub(super) const KEEP_THE_OWNER_OUT: [super::NamedChange; 2] =
    [("0500", |path| chmod(path, 0o500)), ("0555", |path| chmod(path, 0o555))];

fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

/// Everything a take could change about `path`.
pub(super) fn access_of(path: &Path) -> String {
    let meta = std::fs::symlink_metadata(path).unwrap();
    format!(
        "{} {} {:o} {:?}",
        meta.uid(),
        meta.gid(),
        meta.mode(),
        util::dir::testing::access_list_of(path)
    )
}

/// Keeps a file or folder from being renamed or changed, by root too, until it is dropped.
pub(super) struct Pin(PathBuf);

pub(super) fn pin(path: &Path) -> Pin {
    set_flags(path, libc::UF_IMMUTABLE);
    Pin(path.to_path_buf())
}

/// Keeps this process from changing the owner and permissions of a folder until what it returns is dropped.
pub(super) fn keep_from_changing(folder: &Path) -> Pin {
    pin(folder)
}

impl Drop for Pin {
    fn drop(&mut self) {
        set_flags(&self.0, 0);
    }
}

fn set_flags(path: &Path, flags: libc::c_uint) {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: the path is a NUL-terminated string that outlives the call.
    let rc = unsafe { libc::chflags(c_path.as_ptr(), flags) };
    assert_eq!(rc, 0, "chflags: {}", std::io::Error::last_os_error());
}

/// As root, on the elevated lane (the `TUN` label): only root can take a folder of another account.
mod as_root {
    use super::super::*;
    use crate::test_support::skuld_fixtures::TUN;
    use std::os::unix::fs::{chown, MetadataExt};

    #[skuld::test(labels = [TUN], serial = TUN)]
    fn the_folder_of_another_account_that_a_bridge_ran_in_is_taken() {
        const ALICE: u32 = 4242;
        const BOB: u32 = 4243;
        let run = Run::new();
        fs::create_dir_all(&run.state).unwrap();
        for name in [LOCK, "bridge-target.json"] {
            fs::write(run.state.join(name), b"").unwrap();
            chown(run.state.join(name), Some(ALICE), Some(ALICE)).unwrap();
        }
        chown(&run.state, Some(ALICE), Some(ALICE)).unwrap();
        let take = || prepare(&[(FolderKind::State, &run.state)], Some((BOB, BOB)), true);

        let taken = take().unwrap();

        assert_eq!(taken[0].files, [LOCK, "bridge-target.json"]);
        for path in [&run.state, &run.state.join(LOCK), &run.state.join("bridge-target.json")] {
            let found = fs::metadata(path).unwrap();
            assert_eq!((found.uid(), found.gid()), (BOB, BOB), "{path:?}");
        }
        BridgeLiveness::try_acquire(&run.state, Some((BOB, BOB)))
            .unwrap()
            .expect("a bridge starts in the taken folder");
        assert_eq!(take().unwrap(), []);
    }

    #[skuld::test(labels = [TUN], serial = TUN)]
    fn a_lock_file_of_another_account_with_a_second_name_is_replaced() {
        const ALICE: u32 = 4242;
        const BOB: u32 = 4243;
        let run = Run::new();
        fs::create_dir_all(&run.state).unwrap();
        let elsewhere = run.state.with_file_name("elsewhere");
        fs::write(&elsewhere, b"").unwrap();
        fs::hard_link(&elsewhere, run.state.join(LOCK)).unwrap();
        for path in [&elsewhere, &run.state] {
            chown(path, Some(ALICE), Some(ALICE)).unwrap();
        }

        prepare(&[(FolderKind::State, &run.state)], Some((BOB, BOB)), true).unwrap();

        BridgeLiveness::try_acquire(&run.state, Some((BOB, BOB)))
            .unwrap()
            .expect("a bridge starts in the taken folder");
        assert_eq!(fs::metadata(&elsewhere).unwrap().uid(), ALICE);
    }
}
