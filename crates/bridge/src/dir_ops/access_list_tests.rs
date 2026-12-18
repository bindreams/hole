use super::*;
use crate::test_support::macos_files::{add_to_access_list, me};

/// Whether a folder whose access list is `entries` lets anyone but root and the test change it.
fn verdict(entries: &[&str]) -> bool {
    let tmp = tempfile::tempdir().unwrap();
    for entry in entries {
        add_to_access_list(tmp.path(), entry);
    }
    lets_others_change(&File::open(tmp.path()).unwrap(), &[0, me().0]).unwrap()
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
fn a_cleared_list_has_no_entry_left() {
    for entries in [
        &[][..],
        &["everyone allow list", "everyone allow add_file", "everyone deny delete"],
    ] {
        let tmp = tempfile::tempdir().unwrap();
        for entry in entries {
            add_to_access_list(tmp.path(), entry);
        }
        let folder = File::open(tmp.path()).unwrap();
        assert_eq!(has_an_entry(&folder), !entries.is_empty(), "before: {entries:?}");

        clear(&folder).unwrap();

        assert!(!has_an_entry(&folder), "after: {entries:?}");
    }
}

fn has_an_entry(folder: &File) -> bool {
    let mut entry = std::ptr::null_mut();
    // SAFETY: the list is live for the call and `entry` is a valid out-pointer.
    read(folder)
        .unwrap()
        .is_some_and(|list| unsafe { acl_get_entry(list.0, ACL_FIRST_ENTRY, &mut entry) } == 0)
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
