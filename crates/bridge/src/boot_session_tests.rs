use super::*;

#[skuld::test]
fn this_boot_table() {
    for (record, expected) in [
        (BootRecord::ThisBoot, ThisBoot::Restart),
        (BootRecord::AnotherBoot, ThisBoot::FirstStart),
        (BootRecord::Absent, ThisBoot::FirstStart),
        (BootRecord::Unreadable, ThisBoot::Restart),
    ] {
        assert_eq!(this_boot(record), expected, "{record:?}");
    }
}
