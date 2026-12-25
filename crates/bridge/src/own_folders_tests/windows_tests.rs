use std::path::Path;

use crate::test_support::dacl;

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
/// and what is said about it. The list stays; what is returned is what macOS needs.
pub(super) fn keep_from_changing(folder: &Path) -> std::fs::File {
    set_list(folder, "D:P(A;OICI;0x1301bf;;;AU)(A;;0x120089;;;OW)");
    pin(folder)
}

fn set_list(path: &Path, sddl: &str) {
    use std::os::windows::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .access_mode(0x0006_0000) // READ_CONTROL | WRITE_DAC
        .custom_flags(0x0200_0000) // FILE_FLAG_BACKUP_SEMANTICS, for a folder
        .open(path)
        .unwrap();
    dacl::set_object_dacl(&file, sddl);
}

/// The access list of `path`.
pub(super) fn access_of(path: &Path) -> String {
    dacl::dacl_sddl(path)
}

/// Keeps `path` from being renamed until what it returns is dropped: open, and not shared for that.
pub(super) fn pin(path: &Path) -> std::fs::File {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0x3) // FILE_SHARE_READ | FILE_SHARE_WRITE
        .custom_flags(0x0200_0000) // FILE_FLAG_BACKUP_SEMANTICS, for a folder
        .open(path)
        .unwrap()
}
