use super::{current_user, make_files_as_administrators, make_files_as_the_person, set_default_owner};
use crate::dir::testing::runner_is_the_system;

/// Each test of this binary has a process of its own, so the token this changes is no other test's.
#[skuld::test]
fn an_elevated_process_makes_files_as_administrators_also_where_windows_gives_them_to_the_person() {
    make_files_as_the_person().expect("give new files to the person");
    assert!(!runner_is_the_system(), "the files are the person's first");

    make_files_as_administrators().expect("set the owner of new files");

    let elevated = stepstool::is_elevated().expect("whether this process is elevated");
    assert_eq!(runner_is_the_system(), elevated);
}

/// Windows refuses a SID that does not start at a multiple of four, and a constant's bytes can start anywhere.
#[skuld::test]
fn the_owner_is_set_from_bytes_at_any_address() {
    let person = current_user().expect("this process's user");
    for offset in 0..4 {
        let mut bytes = vec![0u8; offset];
        bytes.extend(&person);
        // SAFETY: the bytes from `offset` on are `current_user`'s SID.
        let set = unsafe { set_default_owner(&bytes[offset..]) };
        assert_eq!(set, Ok(()), "{offset} bytes past an aligned address");
    }
}
