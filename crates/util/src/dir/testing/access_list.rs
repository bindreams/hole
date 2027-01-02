//! The access list of a file or folder the test owns, written and read with the system's own tools.

use std::ffi::OsStr;
use std::path::Path;

/// Adds `entry` to the access list of `path`, in the words of `chmod +a`.
pub fn add_to_access_list(path: &Path, entry: &str) {
    run("/bin/chmod", &["+a".as_ref(), entry.as_ref(), path.as_os_str()]);
}

/// The entries of `path`'s access list, as `ls -le` prints them.
pub fn access_list_of(path: &Path) -> Vec<String> {
    let listing = run("/bin/ls", &["-lde".as_ref(), path.as_os_str()]);
    String::from_utf8(listing)
        .unwrap()
        .lines()
        .skip(1)
        .map(str::to_string)
        .collect()
}

/// Runs `program`, which must succeed, and returns what it printed.
pub fn run(program: &str, args: &[&OsStr]) -> Vec<u8> {
    let output = std::process::Command::new(program).args(args).output().unwrap();
    assert!(output.status.success(), "{program} {args:?}: {output:?}");
    output.stdout
}
