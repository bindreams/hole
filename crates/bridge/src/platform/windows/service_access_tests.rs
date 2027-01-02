use std::ffi::OsStr;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use util::dir::Dir;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::Authorization::SE_KERNEL_OBJECT;
use windows::Win32::Security::{
    DuplicateTokenEx, SecurityImpersonation, TokenImpersonation, TOKEN_ALL_ACCESS, TOKEN_DUPLICATE,
};

use super::super::token::open_own_token;
use super::{let_start, set_starters, Starters};
use crate::ipc::GroupAccounts;
use crate::own_folders::own_folders_tests::let_others_in;
use crate::own_folders::service::service_tests::Service;
use crate::test_support::dacl::{object_dacl_sddl, printed_sddl, set_object_dacl};

const GROUP: &str = "S-1-5-21-1234567890-1234567890-1234567890-1093";
const MEMBER: &str = "S-1-5-21-1234567890-1234567890-1234567890-1001";
const OTHER_MEMBER: &str = "S-1-5-21-1234567890-1234567890-1234567890-1002";

/// The access list Windows gives a new service.
const OF_A_NEW_SERVICE: &str =
    "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

/// An object with the list `before`: a copy of this process's token, since a token has every right that a service has, by
/// its number. Windows drops from an entry the rights that the object does not have.
fn object_with(before: &str) -> OwnedHandle {
    let own = open_own_token(TOKEN_DUPLICATE).unwrap();
    let mut copy = HANDLE::default();
    // SAFETY: `own` is open for the call, and the new handle is owned from here on.
    let copy = unsafe {
        DuplicateTokenEx(
            HANDLE(own.as_raw_handle()),
            TOKEN_ALL_ACCESS,
            None,
            SecurityImpersonation,
            TokenImpersonation,
            &mut copy,
        )
        .unwrap();
        OwnedHandle::from_raw_handle(copy.0)
    };
    set_object_dacl(&copy, before);
    copy
}

/// Whether the list `before` was written over for these accounts, and what it is afterwards.
fn after(before: &str, starters: &[&str]) -> (bool, String) {
    after_setting(before, Starters::Exactly(starters))
}

fn after_setting(before: &str, starters: Starters<'_>) -> (bool, String) {
    let object = object_with(before);
    let written = set_starters(HANDLE(object.as_raw_handle()), SE_KERNEL_OBJECT, starters).unwrap();
    (written, object_dacl_sddl(&object))
}

/// `start` is the right to start a service and no other.
fn start(sid: &str) -> String {
    format!("(A;;RP;;;{sid})")
}

#[skuld::test]
fn the_group_and_each_member_get_the_start_right() {
    let expected = format!("{OF_A_NEW_SERVICE}{}{}", start(GROUP), start(MEMBER));

    assert_eq!(
        after(OF_A_NEW_SERVICE, &[GROUP, MEMBER]),
        (true, printed_sddl(&expected))
    );
}

#[skuld::test]
fn a_member_who_joins_gets_it_beside_the_ones_who_have_it() {
    let before = format!("{OF_A_NEW_SERVICE}{}{}", start(GROUP), start(MEMBER));
    let expected = format!("{before}{}", start(OTHER_MEMBER));

    assert_eq!(
        after(&before, &[GROUP, MEMBER, OTHER_MEMBER]),
        (true, printed_sddl(&expected))
    );
}

#[skuld::test]
fn a_former_member_loses_it() {
    let before = format!(
        "{OF_A_NEW_SERVICE}{}{}{}",
        start(GROUP),
        start(MEMBER),
        start(OTHER_MEMBER)
    );
    let expected = format!("{OF_A_NEW_SERVICE}{}{}", start(GROUP), start(OTHER_MEMBER));

    assert_eq!(after(&before, &[GROUP, OTHER_MEMBER]), (true, printed_sddl(&expected)));
    assert_eq!(after(&before, &[]), (true, printed_sddl(OF_A_NEW_SERVICE)));
}

/// The accounts of the members cannot be read, and the group can.
#[skuld::test]
fn members_who_are_not_known_keep_the_right_that_they_have() {
    let members = format!("{OF_A_NEW_SERVICE}{}{}", start(MEMBER), start(OTHER_MEMBER));
    let with_the_group = format!("{members}{}", start(GROUP));

    for (before, written, expected) in [
        (OF_A_NEW_SERVICE, true, &format!("{OF_A_NEW_SERVICE}{}", start(GROUP))),
        (&members, true, &with_the_group),
        (&with_the_group, false, &with_the_group),
    ] {
        assert_eq!(
            after_setting(before, Starters::AtLeast(GROUP)),
            (written, printed_sddl(expected)),
            "{before}"
        );
    }
}

/// What an administrator wrote: another right for a member, more rights than the start for a stranger, a denial, and a
/// start right with a condition on it.
#[skuld::test]
fn foreign_entries_stay() {
    let foreign = format!(
        "D:(D;;WP;;;{MEMBER})(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;WP;;;{MEMBER})(A;;RPWP;;;{OTHER_MEMBER})\
         (XA;;RP;;;{OTHER_MEMBER};(Member_of {{SID(BA)}}))"
    );
    let expected = format!("{foreign}{}{}", start(GROUP), start(MEMBER));

    assert_eq!(after(&foreign, &[GROUP, MEMBER]), (true, printed_sddl(&expected)));
    assert_eq!(after(&expected, &[]), (true, printed_sddl(&foreign)));
}

/// In whatever order the entries are, and among others.
#[skuld::test]
fn an_equal_list_is_not_written() {
    let before = format!(
        "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY){}(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA){}",
        start(MEMBER),
        start(GROUP)
    );

    assert_eq!(after(&before, &[GROUP, MEMBER]), (false, printed_sddl(&before)));
    assert_eq!(after(OF_A_NEW_SERVICE, &[]), (false, printed_sddl(OF_A_NEW_SERVICE)));
}

/// An access list holds 64 KB.
#[skuld::test]
fn more_accounts_than_a_list_holds_are_an_error_that_writes_nothing() {
    let many: Vec<String> = (0..3000)
        .map(|n| format!("S-1-5-21-1234567890-1234567890-1234567890-{}", 2000 + n))
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let object = object_with(OF_A_NEW_SERVICE);

    set_starters(
        HANDLE(object.as_raw_handle()),
        SE_KERNEL_OBJECT,
        Starters::Exactly(&many),
    )
    .unwrap_err();

    assert_eq!(object_dacl_sddl(&object), printed_sddl(OF_A_NEW_SERVICE));
}

/// A reading of the group. `None`: the members could not be read.
fn group(members: Option<&[&str]>) -> Option<GroupAccounts> {
    Some(GroupAccounts {
        group_sid: GROUP.to_owned(),
        member_sids: members.unwrap_or_default().iter().map(|&sid| sid.to_owned()).collect(),
        members_unread: members.is_none().then(|| io::Error::other("no account database")),
    })
}

/// A member who has left loses the right, unless nobody can say who the members are.
#[skuld::test]
fn the_list_is_written_as_the_group_is_read() {
    let former = format!("{OF_A_NEW_SERVICE}{}", start(MEMBER));
    let with_the_group = format!("{OF_A_NEW_SERVICE}{}", start(GROUP));
    // Per row: what is read, whether that is without an error, and the list then.
    let rows = [
        (group(None), false, format!("{former}{}", start(GROUP))),
        (group(Some(&[])), true, with_the_group.clone()),
        (
            group(Some(&[OTHER_MEMBER])),
            true,
            format!("{with_the_group}{}", start(OTHER_MEMBER)),
        ),
        (None, true, OF_A_NEW_SERVICE.to_owned()),
    ];
    let service = Service::installed();
    for (row, (read, is_known, expected)) in rows.into_iter().enumerate() {
        let object = object_with(&former);

        let ended = let_start(&service.own, HANDLE(object.as_raw_handle()), SE_KERNEL_OBJECT, || {
            Ok(read)
        });

        assert_eq!(ended.is_ok(), is_known, "row {row}: {ended:?}");
        assert_eq!(object_dacl_sddl(&object), printed_sddl(&expected), "row {row}");
    }
}

/// Another process that wrote between the reading of the group and the write would be undone by it.
#[skuld::test]
fn the_group_is_read_while_no_other_process_can_write_the_list() {
    let service = Service::installed();
    let state = Dir::open(&service.own.state, false, None).unwrap();
    let is_free = || {
        let locked = file_lock::Exclusive::try_acquire_in(&state, OsStr::new("service-access.lock"));
        locked.unwrap().is_some()
    };
    let object = object_with(OF_A_NEW_SERVICE);
    assert!(is_free());

    let_start(&service.own, HANDLE(object.as_raw_handle()), SE_KERNEL_OBJECT, || {
        assert!(!is_free(), "another can write now");
        Ok(group(Some(&[MEMBER])))
    })
    .unwrap();

    assert!(is_free());
}

/// A lock that others can hold would keep the service from starting.
#[skuld::test]
fn in_a_folder_that_others_can_change_nothing_is_locked_or_written() {
    let service = Service::installed();
    let_others_in(&service.own.state);
    let object = object_with(OF_A_NEW_SERVICE);

    let_start(&service.own, HANDLE(object.as_raw_handle()), SE_KERNEL_OBJECT, || {
        panic!("the group is read without the lock")
    })
    .unwrap_err();

    assert!(!service.own.state.join("service-access.lock").exists());
    assert_eq!(object_dacl_sddl(&object), printed_sddl(OF_A_NEW_SERVICE));
}
