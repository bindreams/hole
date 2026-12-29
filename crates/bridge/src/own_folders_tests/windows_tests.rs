use std::path::Path;

use crate::test_support::dacl;
use crate::test_support::skuld_fixtures::TUN;

/// Windows has no unix ids.
pub(super) const OWNER: super::Owner = None;

/// Gives `path` the list of a folder a person makes at the root of a drive: any account may change it, and the person has
/// no entry of their own.
pub(crate) fn let_others_in(path: &Path) {
    set_list(path, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;AU)");
}

/// Ways to keep the folder's owner from adding a file to it.
pub(super) const KEEP_THE_OWNER_OUT: [super::NamedChange; 2] = [
    ("denied, and others let in", |path| {
        deny_me(path, "(A;OICI;0x1301bf;;;AU)")
    }),
    ("denied", |path| deny_me(path, "")),
];

/// `0x6` is the right to add a file and the right to add a folder.
fn deny_me(path: &Path, more: &str) {
    let me = util::account::current_user_sid().unwrap();
    set_list(
        path,
        &format!("D:P(D;;0x6;;;{me})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me}){more}"),
    );
}

/// Keeps this process from changing the owner and permissions of a folder: `OW` is what its owner may do, here to read it
/// and what is said about it. The list stays after the drop; the returned handle only matches the macOS signature.
pub(super) fn keep_from_changing(folder: &Path) -> std::fs::File {
    set_list(folder, "D:P(A;OICI;0x1301bf;;;AU)(A;;0x120089;;;OW)");
    pin(folder)
}

/// Git Bash enables the backup and restore privileges in an elevated session, and what it starts inherits them.
pub(super) fn without_privileges<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    util::dir::testing::as_unprivileged_thread(f)
}

pub(crate) fn set_list(path: &Path, sddl: &str) {
    use std::os::windows::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .access_mode(0x0006_0000) // READ_CONTROL | WRITE_DAC
        .custom_flags(0x0200_0000) // FILE_FLAG_BACKUP_SEMANTICS, for a folder
        .open(path)
        .unwrap();
    dacl::set_object_dacl(&file, sddl);
}

/// The access list of `path`.
pub(crate) fn access_of(path: &Path) -> String {
    dacl::dacl_sddl(path)
}

/// Keeps `path` from being renamed until what it returns is dropped: open, and not shared for that.
pub(crate) fn pin(path: &Path) -> std::fs::File {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0x3) // FILE_SHARE_READ | FILE_SHARE_WRITE
        .custom_flags(0x0200_0000) // FILE_FLAG_BACKUP_SEMANTICS, for a folder
        .open(path)
        .unwrap()
}

/// The person's own entry reads the same before and after, and what new files inherit is gone.
#[skuld::test]
fn a_changed_folder_that_reads_as_before_is_said_to_be_changed() {
    use super::*;
    let run = Run::with_wrong_state();
    let me = util::account::current_user_sid().unwrap();
    set_list(&run.state, &format!("D:P(A;OICI;0x1301bf;;;{me})"));
    let (folder, mut taken) = judged(&run.state);
    let _running = BridgeLiveness::try_acquire_in(&folder).unwrap().unwrap();
    let before = access_of(&run.state);

    let done = take_locked(FolderKind::State, OWNER, &folder, None, FolderRepair::None, &mut taken);

    assert_eq!(in_use(done.unwrap_err()), run.state);
    assert_ne!(access_of(&run.state), before);
    assert_eq!(taken.now, Ok(taken.was.clone()));
    assert!(taken.folder_changed);
}

/// The files the bridge makes later have no list of their own.
#[skuld::test]
fn a_new_file_in_a_made_or_taken_folder_is_for_the_three_accounts_alone() {
    use super::*;
    let run = Run::new();
    let me = util::account::current_user_sid().unwrap();
    let entries = |sddl: &str| sddl[sddl.find('(').unwrap()..].to_owned();
    let expected = entries(&dacl::printed_sddl(&format!(
        "D:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;{me})"
    )));
    let check = |what: &str| {
        for folder in [&run.state, &run.logs] {
            let file = folder.join(what);
            fs::write(&file, b"x").unwrap();
            assert_eq!(entries(&access_of(&file)), expected, "{what}: {file:?}");
        }
    };

    run.prepare(false).unwrap();
    check("made");
    for folder in [&run.state, &run.logs] {
        let_others_in(folder);
    }
    run.prepare(true).unwrap();
    check("taken");
}

/// On the elevated lane (the `TUN` label): only an elevated process holds the privileges that pass over an access list.
#[skuld::test(labels = [TUN], serial = TUN)]
fn a_folder_that_leaves_this_process_out_is_taken() {
    use super::*;
    const ALICE: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    let run = Run::new();
    fs::create_dir_all(&run.state).unwrap();
    util::dir::with_file_privileges(|| {
        let folder = Dir::open(&run.state, false, None).unwrap();
        folder.set_security(&format!("O:{ALICE}D:P(A;OICI;FA;;;{ALICE})"))
    })
    .unwrap()
    .unwrap();
    let kept_out =
        without_privileges(|| Dir::open(&run.state, false, None).and_then(|folder| folder.reader()?.names()));
    assert_eq!(kept_out.unwrap_err().kind(), io::ErrorKind::PermissionDenied);

    let taken = prepare(&[(FolderKind::State, &run.state)], OWNER, true).unwrap();

    assert_eq!(taken.len(), 1);
    assert_a_bridge_starts_in(&run.state);
    assert_eq!(prepare(&[(FolderKind::State, &run.state)], OWNER, false).unwrap(), []);
}
