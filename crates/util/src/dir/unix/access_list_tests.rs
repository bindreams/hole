use super::*;
use crate::dir::testing::add_to_access_list;

/// Whether a folder whose access list is `entries` lets anyone but root and the test change it.
fn verdict(entries: &[&str]) -> bool {
    let tmp = tempfile::tempdir().unwrap();
    for entry in entries {
        add_to_access_list(tmp.path(), entry);
    }
    // SAFETY: geteuid takes no arguments and cannot fail.
    let me = unsafe { libc::geteuid() };
    lets_others_change(&File::open(tmp.path()).unwrap(), &[0, me]).unwrap()
}

#[skuld::test]
fn an_entry_that_allows_others_a_change_is_found() {
    for right in [
        "add_file",
        "add_subdirectory",
        "delete_child",
        "delete",
        "writeattr",
        "writeextattr",
        "writesecurity",
        "chown",
        "list,search,add_file",
        "add_file,file_inherit,only_inherit",
    ] {
        assert!(verdict(&[&format!("everyone allow {right}")]), "{right}");
    }
}

#[skuld::test]
fn an_entry_that_allows_only_reading_or_denies_is_no_change() {
    assert!(!verdict(&[]), "no access list");
    for entry in [
        "everyone allow list,search,readattr,readextattr,readsecurity",
        "everyone deny delete",
        "everyone deny add_file,delete_child,writesecurity,chown",
    ] {
        assert!(!verdict(&[entry]), "{entry}");
    }
}

#[skuld::test]
fn what_is_allowed_to_root_is_no_change_by_others() {
    assert!(!verdict(&["user:root allow add_file,delete_child"]));
}

#[skuld::test]
fn every_entry_is_read() {
    assert!(verdict(&[
        "user:root allow add_file",
        "everyone allow list",
        "everyone allow add_file",
        "everyone deny delete",
    ]));
}

#[skuld::test]
fn an_entry_that_allows_others_only_reading_lets_them_in() {
    let tmp = tempfile::tempdir().unwrap();
    // SAFETY: geteuid takes no arguments and cannot fail.
    let me = unsafe { libc::geteuid() };
    let let_in = || lets_others_in(&File::open(tmp.path()).unwrap(), &[0, me]).unwrap();
    add_to_access_list(tmp.path(), "everyone deny delete");
    add_to_access_list(tmp.path(), "user:root allow list,search");
    assert!(!let_in());
    add_to_access_list(tmp.path(), "everyone allow list");
    assert!(let_in());
}
