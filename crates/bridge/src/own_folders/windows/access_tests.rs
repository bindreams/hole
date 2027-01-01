use super::*;
use crate::test_support::dacl::set_object_dacl;

#[skuld::test]
fn rights_are_sorted_into_what_a_person_is_told() {
    let table = [
        (0, None),
        (0x0012_0089, Some(Rights::Read)),
        (0x0012_00a9, Some(Rights::Read)),
        (0x8000_0000, Some(Rights::Read)),
        (0xa000_0000, Some(Rights::Read)),
        (0x0000_0002, Some(Rights::Add)),
        (0x0000_0004, Some(Rights::Add)),
        (0x0012_01bf, Some(Rights::Add)),
        (0x0000_0040, Some(Rights::Change)),
        (0x0000_0042, Some(Rights::Change)),
        (0x0004_0000, Some(Rights::Change)),
        (0x4000_0000, Some(Rights::Change)),
        (0x001e_01ff, Some(Rights::Change)),
        (0x001f_01ff, Some(Rights::Full)),
        (0x1000_0000, Some(Rights::Full)),
    ];
    for (mask, rights) in table {
        assert_eq!(Rights::of(mask, false), rights, "{mask:#x}");
        let for_files_too = match rights {
            Some(Rights::Add) => Some(Rights::Change),
            rights => rights,
        };
        assert_eq!(Rights::of(mask, true), for_files_too, "{mask:#x}");
    }
}

/// The access to a file whose list is `sddl`.
pub(in crate::own_folders::windows) fn access_with(sddl: &str) -> Access {
    use std::os::windows::fs::OpenOptionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("file");
    std::fs::write(&path, b"x").unwrap();
    let file = std::fs::OpenOptions::new()
        .access_mode(0x0006_0000) // READ_CONTROL | WRITE_DAC
        .open(&path)
        .unwrap();
    set_object_dacl(&file, sddl);
    Access::of(&file).unwrap()
}

#[skuld::test]
fn a_real_list_is_read_entry_by_entry() {
    let entry = |sid: &str, rights| Entry {
        sid: sid.to_owned(),
        rights,
        only_inherited: false,
    };

    let access = access_with("D:P(D;;FW;;;WD)(D;OICIIO;FW;;;BU)(A;;FA;;;BA)(A;;FR;;;BU)");
    assert_eq!(
        access.entries,
        [entry("S-1-5-32-544", Rights::Full), entry("S-1-5-32-545", Rights::Read)]
    );
    assert_eq!(access.denied, ["S-1-1-0"]);
    assert_eq!(access_with("D:P").entries, []);
    assert_eq!(
        access_with("D:NO_ACCESS_CONTROL").entries,
        [entry("S-1-1-0", Rights::Full)]
    );
}

#[skuld::test]
fn an_access_is_told_by_rights_and_each_account_once() {
    let entry = |sid: &str, rights, only_inherited| Entry {
        sid: sid.to_owned(),
        rights,
        only_inherited,
    };
    let access = Access {
        owner: "alice".into(),
        entries: vec![
            entry("Users", Rights::Read, false),
            entry("bob", Rights::Full, false),
            entry("bob", Rights::Full, true),
            entry("SYSTEM", Rights::Full, false),
            entry("Users", Rights::Change, true),
        ],
        denied: vec!["carol".into(), "dave".into()],
    };

    assert_eq!(
        access.describe(|sid| Ok(sid.to_owned())),
        "owned by alice, full control for bob and SYSTEM, read for Users, change in new files for Users, \
         some access denied to carol and dave"
    );
}

#[skuld::test]
fn an_account_whose_name_cannot_be_looked_up_is_told_by_its_sid() {
    let access = Access {
        owner: "S-1-5-21-1".into(),
        entries: vec![],
        denied: vec![],
    };

    let told = access.describe(|_| Err(io::Error::other("no answer")));

    assert_eq!(told, "owned by S-1-5-21-1");
}
