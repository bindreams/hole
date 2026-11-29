use windows_registry::{Key, Type};

use super::*;
use crate::test_support::registry_scratch::ScratchKey;

/// The name `tauri-plugin-autostart` gives Hole's values: the product name.
const NAME: &str = "Hole";

/// What `auto-launch` 0.6 writes to `StartupApproved\Run` on enable: "enabled", no timestamp.
const APPROVED: [u8; 12] = [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

const AREA: &str = "autostart-entries";

/// A scratch key standing in for one root (HKLM or a user's hive), with both subkeys made.
fn root(test: &str) -> (ScratchKey, Key) {
    let (scratch, key) = ScratchKey::created(AREA, test);
    key.create(RUN_KEY).expect("create Run");
    key.create(STARTUP_APPROVED_RUN_KEY)
        .expect("create StartupApproved\\Run");
    (scratch, key)
}

/// Both of Hole's values under `root`, as an enable writes them.
fn enable(root: &Key) {
    run(root)
        .set_string(NAME, r"C:\Program Files\hole\bin\hole.exe --no-show-dashboard")
        .expect("set Run");
    approved(root)
        .set_bytes(NAME, Type::Bytes, &APPROVED)
        .expect("set StartupApproved");
}

fn run(root: &Key) -> Key {
    root.create(RUN_KEY).expect("open Run")
}

fn approved(root: &Key) -> Key {
    root.create(STARTUP_APPROVED_RUN_KEY)
        .expect("open StartupApproved\\Run")
}

fn has(key: &Key, name: &str) -> bool {
    key.get_type(name).is_ok()
}

// One root ------------------------------------------------------------------------------------------------------------

#[skuld::test]
fn deletes_both_values() {
    let (_scratch, key) = root("both");
    enable(&key);

    let removal = remove_from_root(&key, NAME).expect("remove");

    assert!(!has(&run(&key), NAME), "Run\\Hole is gone");
    assert!(!has(&approved(&key), NAME), "StartupApproved\\Run\\Hole is gone");
    assert_eq!(
        removal,
        Removal {
            run: true,
            startup_approved: true
        }
    );
}

#[skuld::test]
fn leaves_other_programs_alone() {
    let (_scratch, key) = root("others");
    enable(&key);
    run(&key)
        .set_string("OneDrive", r"C:\OneDrive.exe /background")
        .expect("set");
    approved(&key)
        .set_bytes("OneDrive", Type::Bytes, &[3, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8])
        .expect("set");

    remove_from_root(&key, NAME).expect("remove");

    assert_eq!(
        run(&key).get_string("OneDrive").expect("still there"),
        r"C:\OneDrive.exe /background"
    );
    assert_eq!(
        approved(&key).get_value("OneDrive").expect("still there").to_vec(),
        vec![3, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]
    );
}

#[skuld::test]
fn a_turned_off_entry_loses_its_startup_approved_value() {
    // `auto-launch`'s disable deletes only the Run value: a person who turned the setting off still holds this one.
    let (_scratch, key) = root("turned-off");
    approved(&key).set_bytes(NAME, Type::Bytes, &APPROVED).expect("set");

    let removal = remove_from_root(&key, NAME).expect("remove");

    assert!(!has(&approved(&key), NAME), "StartupApproved\\Run\\Hole is gone");
    assert_eq!(
        removal,
        Removal {
            run: false,
            startup_approved: true
        }
    );
}

#[skuld::test]
fn absent_keys_are_not_an_error() {
    // A hive where nothing was ever registered: `.DEFAULT`, a service account, a `_Classes` hive.
    let (_scratch, key) = ScratchKey::created(AREA, "absent");

    let removal = remove_from_root(&key, NAME).expect("nothing to delete is not a failure");

    assert_eq!(
        removal,
        Removal {
            run: false,
            startup_approved: false
        }
    );
}

#[skuld::test]
fn a_value_of_another_type_is_still_deleted() {
    let (_scratch, key) = root("other-type");
    run(&key).set_u32(NAME, 1).expect("set");

    remove_from_root(&key, NAME).expect("remove");

    assert!(
        !has(&run(&key), NAME),
        "the value is matched by name, whatever its type"
    );
}

// Every root ----------------------------------------------------------------------------------------------------------

#[skuld::test]
fn the_roots_are_the_machine_and_every_loaded_hive() {
    let sid = crate::target::current_user_sid().expect("this process's SID");

    let (roots, missed) = roots();

    assert!(missed.is_empty(), "the list of loaded hives was read whole: {missed:?}");
    for wanted in [
        Root::Machine,
        Root::User(sid),
        Root::User(".DEFAULT".to_owned()),
        Root::User("S-1-5-18".to_owned()),
    ] {
        assert!(roots.contains(&wanted), "{wanted:?} is among {roots:?}");
    }
}

#[skuld::test]
fn one_failed_root_does_not_stop_the_rest() {
    // Unelevated, HKLM's Run key opens read-only: the write open is denied, as it would be for a hive whose DACL
    // refuses SYSTEM.
    let (_scratch, key) = root("after-a-failure");
    enable(&key);

    let result = remove_over(
        [
            (Root::Machine.label(), Root::Machine.open()),
            ("scratch".to_owned(), Ok(key.open("").expect("a second handle"))),
        ],
        NAME,
        Vec::new(),
    );

    let error = result.expect_err("a root that could not be cleaned fails the pass");
    let labels: Vec<&str> = error
        .missed
        .iter()
        .map(|missed| match missed {
            Missed::Root { label, .. } => label.as_str(),
            other => panic!("only a root failed: {other:?}"),
        })
        .collect();
    assert_eq!(labels, ["HKLM"]);
    assert!(!has(&run(&key), NAME), "the root after the failed one was cleaned");
    assert!(!has(&approved(&key), NAME));
}

#[skuld::test]
fn a_user_root_is_that_users_hive() {
    // `HKU\<own SID>` and HKCU are one hive, so a key made under HKCU is seen under the root.
    let sid = crate::target::current_user_sid().expect("this process's SID");
    let (scratch, _key) = ScratchKey::created(AREA, "hive");

    let hive = Root::User(sid.clone()).open().expect("open the hive");

    assert!(hive.open(scratch.path()).is_ok(), "the scratch key is in HKU\\{sid}");
    assert_eq!(Root::User(sid.clone()).label(), format!(r"HKU\{sid}"));
}
