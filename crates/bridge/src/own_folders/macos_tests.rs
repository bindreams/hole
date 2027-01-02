use super::*;
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use util::dir::testing::add_to_access_list;

#[skuld::test]
fn a_folder_is_as_made_with_its_mode_or_a_stricter_one_for_others() {
    let table = [
        (0o700, 0o700, true),
        (0o040700, 0o700, true),
        (0o2700, 0o700, true),
        (0o750, 0o700, false),
        (0o701, 0o700, false),
        (0o500, 0o700, false),
        (0o1700, 0o700, false),
        (0o755, 0o755, true),
        (0o700, 0o755, true),
        (0o775, 0o755, false),
        (0o1755, 0o755, false),
    ];
    for (mode, made, expected) in table {
        assert_eq!(as_made(mode, made), expected, "{mode:o} for {made:o}");
    }
}

#[skuld::test]
fn a_folder_others_cannot_enter_is_opened() {
    let tmp = tempfile::tempdir().unwrap();
    let kind = FolderKind::Service(ServiceFolder::Root);
    for (found, left) in [
        (0o700, 0o755),
        (0o750, 0o755),
        (0o711, 0o755),
        (0o705, 0o755),
        (0o755, 0o755),
        // Nothing is taken away here.
        (0o2755, 0o2755),
    ] {
        std::fs::set_permissions(tmp.path(), Permissions::from_mode(found)).unwrap();
        let folder = Dir::open(tmp.path(), false, None).unwrap();

        open_to_readers(&folder, kind).unwrap();

        let mode = std::fs::metadata(tmp.path()).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, left, "from {found:o}");
    }
}

#[skuld::test]
fn a_mode_reads_as_ls_prints_it() {
    let table = [
        (0o750, "rwxr-x---"),
        (0o700, "rwx------"),
        (0o1777, "rwxrwxrwt"),
        (0o1700, "rwx-----T"),
        (0o040755, "rwxr-xr-x"),
    ];
    for (mode, text) in table {
        assert_eq!(mode_text(mode), text, "{mode:o}");
    }
}

#[skuld::test]
fn an_account_is_shown_by_name_and_one_without_or_whose_lookup_fails_by_number() {
    const UNKNOWN: u32 = 3_999_999_999;
    assert_eq!(ownership(0, 0, 0o700), "root:wheel rwx------");
    assert_eq!(ownership(UNKNOWN, UNKNOWN, 0o700), "3999999999:3999999999 rwx------");
    let failed = named(|_, _| (libc::EIO, None));
    assert_eq!(failed.as_ref().unwrap_err().raw_os_error(), Some(libc::EIO));
    assert_eq!(name_or_number(failed, 501), "501");
}

fn folder_with(path: &Path, mode: u32) -> Dir {
    std::fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    Dir::open(path, false, None).unwrap()
}

#[skuld::test]
fn an_access_list_that_lets_others_read_is_wrong_for_the_state_folder_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = folder_with(tmp.path(), 0o700);
    assert_eq!(mismatch(&folder, FolderKind::State, None).unwrap(), None);

    add_to_access_list(tmp.path(), "everyone allow list");

    assert_eq!(mismatch(&folder, FolderKind::Logs, None).unwrap(), None);
    let Mismatch { is, should, .. } = mismatch(&folder, FolderKind::State, None).unwrap().unwrap();
    assert!(
        is.ends_with(" rwx------ with an access list that lets others in"),
        "{is}"
    );
    assert!(should.ends_with(" rwx------ with no access list"), "{should}");
}

#[skuld::test]
fn a_folder_of_another_owner_is_wrong() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = folder_with(tmp.path(), 0o700);
    let (uid, gid) = ids(None);

    let Mismatch { is, should, .. } = mismatch(&folder, FolderKind::State, Some((uid + 1_000_000, gid)))
        .unwrap()
        .unwrap();

    assert!(is.starts_with(&name_or_number(user_name(uid), uid)), "{is}");
    assert!(should.starts_with(&(uid + 1_000_000).to_string()), "{should}");
}

/// Whoever owns a folder can change its mode.
#[skuld::test]
fn others_could_change_a_folder_they_own_or_may_write_in() {
    let table = [
        (0, 0o755, false),
        (501, 0o700, false),
        (0, 0o1700, false),
        (0, 0o775, true),
        (0, 0o702, true),
        (502, 0o700, true),
    ];
    for (uid, mode, expected) in table {
        assert_eq!(could_be_changed(uid, mode, [0, 501]), expected, "{uid} {mode:o}");
    }
}

#[skuld::test]
fn an_access_list_lets_others_change_a_folder_only_if_it_says_so() {
    for (entry, expected) in [("everyone allow list", false), ("everyone allow add_file", true)] {
        let tmp = tempfile::tempdir().unwrap();
        let folder = folder_with(tmp.path(), 0o700);
        add_to_access_list(tmp.path(), entry);
        let found = mismatch(&folder, FolderKind::Service(ServiceFolder::State), None)
            .unwrap()
            .unwrap();
        assert_eq!(found.others_could_change, expected, "{entry}");
    }
}
