use super::access::access_tests::access_with;
use super::*;

const SYSTEM: &str = util::dir::SYSTEM.sid;
const ADMINISTRATORS: &str = util::dir::ADMINISTRATORS.sid;
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

const ME: &str = "S-1-5-21-1-2-3-1001";
/// A member of Administrators.
const ADMIN: &str = "S-1-5-21-1-2-3-1002";
const ALICE: &str = "S-1-5-21-1-2-3-1003";
const USERS: &str = "S-1-5-32-545";
const CREATOR_GROUP: &str = "S-1-3-1";

fn entry(sid: &str, rights: Rights) -> Entry {
    Entry {
        sid: sid.to_owned(),
        rights,
        only_inherited: false,
    }
}

fn inherited(sid: &str, rights: Rights) -> Entry {
    Entry {
        only_inherited: true,
        ..entry(sid, rights)
    }
}

/// Whether a folder `owner` owns, with full control for this account and `more`, is right for (state, logs).
fn verdicts(owner: &str, more: &[Entry]) -> (bool, bool) {
    let mut entries = vec![entry(ME, Rights::Full)];
    entries.extend_from_slice(more);
    let access = Access {
        owner: owner.to_owned(),
        entries,
        denied: vec![],
    };
    let of = |kind| as_made(&access, kind, ME, || Ok(vec![ADMIN.to_owned()])).right;
    (of(FolderKind::State), of(FolderKind::Logs))
}

#[skuld::test]
fn only_a_trusted_account_may_own_the_folder() {
    for owner in [ME, SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER, ADMIN] {
        assert_eq!(verdicts(owner, &[]), (true, true), "{owner}");
    }
    assert_eq!(verdicts(ALICE, &[]), (false, false));
}

#[skuld::test]
fn others_may_read_the_logs_and_change_nothing() {
    for sid in [ALICE, USERS, CREATOR_GROUP] {
        assert_eq!(verdicts(ME, &[entry(sid, Rights::Read)]), (false, true), "{sid}");
        assert_eq!(verdicts(ME, &[entry(sid, Rights::Change)]), (false, false), "{sid}");
        assert_eq!(verdicts(ME, &[entry(sid, Rights::Full)]), (false, false), "{sid}");
        assert_eq!(verdicts(ME, &[inherited(sid, Rights::Change)]), (false, false), "{sid}");
    }
    for sid in [SYSTEM, ADMINISTRATORS, ADMIN, CREATOR_OWNER, OWNER_RIGHTS] {
        assert_eq!(verdicts(ME, &[entry(sid, Rights::Full)]), (true, true), "{sid}");
    }
}

#[skuld::test]
fn a_folder_no_trusted_account_controls_in_full_is_not_right() {
    for entries in [
        vec![],
        vec![entry(ME, Rights::Change)],
        vec![inherited(ME, Rights::Full)],
        vec![entry(CREATOR_OWNER, Rights::Full)],
    ] {
        let access = Access {
            owner: ME.to_owned(),
            entries,
            denied: vec![],
        };
        assert!(
            !as_made(&access, FolderKind::Logs, ME, || Ok(vec![])).right,
            "{access:?}"
        );
    }
}

#[skuld::test]
fn the_administrators_are_looked_up_only_for_an_unknown_account_and_a_failure_trusts_none_and_is_returned() {
    let judge = |sid| {
        let access = Access {
            owner: SYSTEM.to_owned(),
            entries: vec![entry(ME, Rights::Full), entry(sid, Rights::Full)],
            denied: vec![],
        };
        as_made(&access, FolderKind::State, ME, || Err(io::Error::other("unreadable")))
    };
    let known = judge(ADMINISTRATORS);
    assert!(known.right && known.administrators_unlisted.is_none());
    let unknown = judge(ALICE);
    assert!(!unknown.right);
    assert_eq!(unknown.administrators_unlisted.unwrap().to_string(), "unreadable");
}

#[skuld::test]
fn a_well_known_account_is_shown_by_name_and_an_unknown_one_by_sid() {
    // The names are in Windows' language; the machine's own lookup the other way knows them.
    let system = group::account_name(SYSTEM).unwrap();
    assert_eq!(group::lookup_sid(&system).unwrap().as_deref(), Some(SYSTEM), "{system}");
    assert_eq!(group::account_name(ALICE).unwrap(), ALICE);
}

#[skuld::test]
fn the_machine_has_an_administrator() {
    assert!(!group::administrators().unwrap().is_empty());
}

/// Whether a folder of the service that SYSTEM owns, with the list `sddl`, is right.
fn is_right_for_the_service(sddl: &str, kind: FolderKind) -> bool {
    let access = Access {
        owner: SYSTEM.to_owned(),
        ..access_with(sddl)
    };
    is_right_without_a_person(&access, kind, &ServiceAccount::installed())
}

/// The lists of an installed Hole 0.7.2. Any account may add a file to the outer folder, which is taken away.
#[skuld::test]
fn of_an_older_install_the_state_folder_is_right_and_the_outer_one_is_wrong_but_was_not_open_to_a_change() {
    let root = "D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIIOID;GA;;;CO)(A;OICIID;0x1200a9;;;BU)\
                (A;CIID;DCLCRPCR;;;BU)";
    let state = "D:PAI(A;;FA;;;SY)(A;OICIIO;GA;;;SY)(A;;FA;;;BA)(A;OICIIO;GA;;;BA)";
    for folder in [ServiceFolder::Root, ServiceFolder::Logs] {
        let access = Access {
            owner: SYSTEM.to_owned(),
            ..access_with(root)
        };
        let verdict = as_made(&access, FolderKind::Service(folder), SYSTEM, || Ok(vec![]));
        assert!(!verdict.right && !verdict.others_can_change, "{folder:?}");
    }
    assert!(is_right_for_the_service(
        state,
        FolderKind::Service(ServiceFolder::State)
    ));
    assert!(!is_right_for_the_service(
        root,
        FolderKind::Service(ServiceFolder::State)
    ));
}

#[skuld::test]
fn an_outer_folder_others_may_do_more_than_read_is_wrong() {
    let table = [
        ("(A;OICI;0x1200a9;;;BU)", true),
        ("(A;CI;DCLCRPCR;;;BU)", false),
        ("(A;OICI;DCLCRPCR;;;BU)", false),
        ("(A;OICIIO;FW;;;BU)", false),
        ("(A;CI;DT;;;BU)", false),
        ("(A;CI;0x1301bf;;;BU)", false),
    ];
    for (entry, right) in table {
        let list = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA){entry}");
        assert_eq!(
            is_right_for_the_service(&list, FolderKind::Service(ServiceFolder::Root)),
            right,
            "{entry}"
        );
    }
}

#[skuld::test]
fn a_folder_is_given_to_the_service_without_the_persons_entry() {
    let with_a_person = made_list(FolderKind::Service(ServiceFolder::State), Some(ME));
    assert!(!is_right_for_the_service(
        &with_a_person,
        FolderKind::Service(ServiceFolder::State)
    ));
    for kind in [
        FolderKind::Service(ServiceFolder::State),
        FolderKind::Service(ServiceFolder::Root),
    ] {
        assert!(
            is_right_for_the_service(&made_list(kind, Some(&ServiceAccount::installed().0)), kind),
            "{kind:?}"
        );
    }
}

/// Whoever owns a folder can write a new list for it.
#[skuld::test]
fn others_could_change_a_folder_they_own_or_may_write_or_add_to() {
    // (owner, an entry, in the service's state folder, in its outer folders)
    let table = [
        (SYSTEM, entry(USERS, Rights::Read), false, false),
        (SYSTEM, entry(USERS, Rights::Add), true, false),
        (SYSTEM, entry(USERS, Rights::Change), true, true),
        (SYSTEM, inherited(USERS, Rights::Full), true, true),
        (SYSTEM, entry(ADMINISTRATORS, Rights::Full), false, false),
        (ALICE, entry(SYSTEM, Rights::Full), true, true),
    ];
    for (owner, more, state, outer) in table {
        let access = Access {
            owner: owner.to_owned(),
            entries: vec![more],
            denied: vec![],
        };
        let could = |kind| as_made(&access, kind, SYSTEM, || Ok(vec![])).others_can_change;
        for (kind, expected) in [
            (FolderKind::Service(ServiceFolder::State), state),
            (FolderKind::Service(ServiceFolder::Logs), outer),
            (FolderKind::Service(ServiceFolder::Root), outer),
        ] {
            assert_eq!(could(kind), expected, "{kind:?}: {access:?}");
        }
    }
}
