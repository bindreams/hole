use windows::Win32::Security::PSID;

use super::{current_user, make_files_as_administrators, set_default_owner};
use crate::dir::testing::runner_is_the_system;

/// Each test of this binary has a process of its own, so the token this changes is no other test's.
#[skuld::test]
fn an_elevated_process_makes_files_as_administrators_also_where_windows_gives_them_to_the_person() {
    let person = current_user().expect("this process's user");
    set_default_owner(PSID(person.as_ptr().cast_mut().cast())).expect("give new files to the person");
    assert!(!runner_is_the_system(), "the files are the person's first");

    make_files_as_administrators().expect("set the owner of new files");

    let elevated = stepstool::is_elevated().expect("whether this process is elevated");
    assert_eq!(runner_is_the_system(), elevated);
}
