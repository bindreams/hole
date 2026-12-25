//! Who a test runs as, and the extended attributes of the files it makes, for the tests of what root runs on macOS.

use std::ffi::{CString, OsStr};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

pub(crate) const USER: u32 = 4242;

/// The test's own `(uid, gid)`.
pub(crate) fn me() -> (u32, u32) {
    // SAFETY: geteuid and getegid take no arguments and cannot fail.
    unsafe { (libc::geteuid(), libc::getegid()) }
}

fn c_path(path: &Path) -> CString {
    CString::new(path.as_os_str().as_bytes()).unwrap()
}

/// Gives `path` the quarantine mark a download carries.
pub(crate) fn quarantine(path: &Path) {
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
pub(crate) fn xattr_list_len(path: &Path) -> isize {
    // SAFETY: a null buffer of size 0 asks only for the length.
    let len = unsafe { libc::listxattr(c_path(path).as_ptr(), std::ptr::null_mut(), 0, libc::XATTR_NOFOLLOW) };
    assert!(len >= 0, "list the attributes: {}", io::Error::last_os_error());
    len
}

/// Adds `entry` to the access list of `path`, in the words of `chmod +a`.
pub(crate) fn add_to_access_list(path: &Path, entry: &str) {
    run("/bin/chmod", &["+a".as_ref(), entry.as_ref(), path.as_os_str()]);
}

/// The entries of `path`'s access list, as `ls -le` prints them.
pub(crate) fn access_list_of(path: &Path) -> Vec<String> {
    let listing = run("/bin/ls", &["-lde".as_ref(), path.as_os_str()]);
    String::from_utf8(listing)
        .unwrap()
        .lines()
        .skip(1)
        .map(str::to_string)
        .collect()
}

/// Runs `program`, which must succeed, and returns what it printed.
pub(crate) fn run(program: &str, args: &[&OsStr]) -> Vec<u8> {
    #[allow(clippy::disallowed_methods)] // a test fixture, at an absolute path
    let output = std::process::Command::new(program).args(args).output().unwrap();
    assert!(output.status.success(), "{program} {args:?}: {output:?}");
    output.stdout
}
