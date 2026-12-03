//! Every root here is a scratch key: these tests delete values, and the real roots are the machine's own.

use garter::tracing_test::captured;
use windows::Win32::System::Registry::KEY_ENUMERATE_SUB_KEYS;
use windows_registry::{Key, Type, CURRENT_USER};

use super::*;
use crate::test_support::registry_scratch::ScratchKey;

/// The name `tauri-plugin-autostart` gives Hole's values: the product name.
const NAME: &str = "Hole";

/// What `auto-launch` 0.6 writes to `StartupApproved\Run` on enable: "enabled", no timestamp.
const APPROVED: [u8; 12] = [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// A DACL that refuses `KEY_SET_VALUE` to everyone, administrators and SYSTEM included.
const NO_SET_VALUE: &str = "D:(D;;0x2;;;WD)(A;;KA;;;WD)";
/// A DACL that refuses `KEY_READ` to everyone.
const NO_READ: &str = "D:(D;;KR;;;WD)(A;;KA;;;WD)";

/// A DACL that gives everyone every right.
const ALL_ACCESS: &str = "D:(A;;KA;;;WD)";

const AREA: &str = "autostart-entries";

/// A scratch key standing in for one root (HKLM or a user's hive), with both subkeys made.
fn root(test: &str) -> (ScratchKey, Key) {
    let (scratch, key) = ScratchKey::created(AREA, test);
    make_keys(&key);
    (scratch, key)
}

fn make_keys(root: &Key) {
    run(root);
    approved(root);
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

/// Whether `root` holds neither of Hole's values.
fn clean(root: &Key) -> bool {
    !has(&root.open(RUN_KEY).expect("open Run"), NAME)
        && !has(
            &root.open(STARTUP_APPROVED_RUN_KEY).expect("open StartupApproved\\Run"),
            NAME,
        )
}

// One root ------------------------------------------------------------------------------------------------------------

#[track_caller]
fn assert_removed(removal: &Removal, removed: usize) {
    assert_eq!(removal.removed, removed);
    assert!(removal.failed.is_empty(), "{removal:?}");
}

#[skuld::test]
fn deletes_both_values() {
    let (_scratch, key) = root("both");
    enable(&key);

    let removal = remove_from_root(&key, NAME);

    assert!(!has(&run(&key), NAME), "Run\\Hole is gone");
    assert!(!has(&approved(&key), NAME), "StartupApproved\\Run\\Hole is gone");
    assert_removed(&removal, 2);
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

    assert_removed(&remove_from_root(&key, NAME), 2);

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

    let removal = remove_from_root(&key, NAME);

    assert!(!has(&approved(&key), NAME), "StartupApproved\\Run\\Hole is gone");
    assert_removed(&removal, 1);
}

#[skuld::test]
fn absent_keys_are_not_an_error() {
    // A hive where nothing was ever registered: `.DEFAULT`, a service account, a `_Classes` hive.
    let (_scratch, key) = ScratchKey::created(AREA, "absent");

    assert_removed(&remove_from_root(&key, NAME), 0);
}

#[skuld::test]
fn a_value_of_another_type_is_still_deleted() {
    let (_scratch, key) = root("other-type");
    run(&key).set_u32(NAME, 1).expect("set");

    assert_removed(&remove_from_root(&key, NAME), 1);

    assert!(
        !has(&run(&key), NAME),
        "the value is matched by name, whatever its type"
    );
}

#[skuld::test]
fn a_root_deleted_after_it_was_opened_is_missed_as_gone() {
    let (scratch, key) = root("deleted");
    CURRENT_USER.remove_tree(scratch.path()).expect("delete the root");

    let missed = remove_from_root(&key, NAME).missed("HKU");

    assert_eq!(missed.len(), 2, "{missed:?}");
    assert!(missed.iter().all(Missed::gone), "{missed:?}");
}

#[skuld::test]
fn a_denied_path_is_not_missed_as_gone() {
    let (scratch, key) = root("denied-not-gone");
    let run = scratch.child(RUN_KEY);
    run.set_dacl(NO_SET_VALUE);

    let missed = remove_from_root(&key, NAME).missed("HKU");

    assert_eq!(missed.len(), 1, "{missed:?}");
    assert!(!missed[0].gone(), "{missed:?}");
}

// Visits of one hive --------------------------------------------------------------------------------------------------

fn missed_value(path: &str, code: u32) -> Missed {
    Missed::Value {
        key: path.to_owned(),
        error: Error::from_hresult(windows::Win32::Foundation::WIN32_ERROR(code).to_hresult()),
    }
}

const NOT_FOUND: u32 = 2;
const DENIED: u32 = 5;
const KEY_DELETED: u32 = 1018;

/// A visit that missed `name`, for the reason its variant stands for.
fn gone(name: &str) -> Visit {
    Visit::Gone(vec![missed_value(name, KEY_DELETED)])
}

fn failed(name: &str) -> Visit {
    Visit::Failed(vec![missed_value(name, DENIED)])
}

fn names(missed: &[Missed]) -> Vec<String> {
    let name = |missed: &Missed| match missed {
        Missed::Value { key, .. } => key.clone(),
        Missed::Hive { hive, .. } => hive.clone(),
        Missed::UserListCut => unreachable!("no visit gives this"),
    };
    missed.iter().map(name).collect()
}

#[skuld::test]
fn a_visit_is_gone_only_if_each_of_its_misses_is() {
    let ends = |codes: &[u32]| match Visit::of(codes.iter().map(|code| missed_value("a", *code)).collect()) {
        Visit::Cleaned => "cleaned",
        Visit::Gone(_) => "gone",
        Visit::Failed(_) => "failed",
    };

    assert_eq!(ends(&[]), "cleaned");
    assert_eq!(ends(&[KEY_DELETED]), "gone");
    assert_eq!(ends(&[NOT_FOUND]), "gone");
    assert_eq!(ends(&[KEY_DELETED, KEY_DELETED]), "gone");
    assert_eq!(ends(&[DENIED]), "failed");
    assert_eq!(ends(&[DENIED, KEY_DELETED]), "failed");
    assert_eq!(ends(&[KEY_DELETED, DENIED]), "failed");
}

#[skuld::test]
fn what_the_visits_leave_missed() {
    use Visit::Cleaned;
    /// The visits; what is missed if the hive may be loaded; what is missed if it is known not to be.
    type Case = (Vec<Visit>, &'static [&'static str], &'static [&'static str]);
    let cases: Vec<Case> = vec![
        (vec![Cleaned], &[], &[]),
        (vec![gone("1")], &["1"], &[]),
        (vec![failed("1")], &["1"], &["1"]),
        (vec![gone("1"), Cleaned], &[], &[]),
        (vec![failed("1"), Cleaned], &[], &[]),
        (vec![gone("1"), gone("2")], &["2"], &[]),
        (vec![failed("1"), failed("2")], &["2"], &["2"]),
        (vec![gone("1"), failed("2")], &["2"], &["2"]),
        (vec![failed("1"), gone("2")], &["1"], &["1"]),
        (vec![failed("1"), gone("2"), gone("3")], &["1"], &["1"]),
        (vec![failed("1"), gone("2"), Cleaned], &[], &[]),
    ];
    for (visits, loaded, not_loaded) in cases {
        assert_eq!(
            names(&left_missed(visits.clone(), true)),
            loaded,
            "may be loaded: {visits:?}"
        );
        assert_eq!(
            names(&left_missed(visits.clone(), false)),
            not_loaded,
            "not loaded: {visits:?}"
        );
    }
}

#[skuld::test]
fn which_listed_hives_are_visited() {
    use Visit::Cleaned;
    let visits: BTreeMap<String, Vec<Visit>> = [
        ("cleaned", vec![Cleaned]),
        ("gone", vec![gone("1")]),
        ("failed", vec![failed("1")]),
        ("gone twice", vec![gone("1"), gone("2")]),
        ("failed twice", vec![failed("1"), failed("2")]),
        ("cleaned last", vec![gone("1"), Cleaned]),
    ]
    .into_iter()
    .map(|(hive, visits)| (hive.to_owned(), visits))
    .collect();
    let cases: [(&[&str], &[&str]); 9] = [
        (&[], &[]),
        (&["new"], &["new"]),
        (&["cleaned"], &[]),
        (&["cleaned last"], &[]),
        (&["gone"], &["gone"]),
        (&["failed"], &["failed"]),
        // A second visit was no better: no other is made for it alone.
        (&["gone twice", "failed twice"], &[]),
        (&["gone twice", "new"], &["gone twice", "new"]),
        (&["cleaned", "failed twice", "gone"], &["failed twice", "gone"]),
    ];
    for (listed, visited) in cases {
        let listed: Vec<String> = listed.iter().map(|hive| hive.to_string()).collect();
        assert_eq!(to_visit(&visits, &listed), visited, "{listed:?}");
    }
}

// Every root ----------------------------------------------------------------------------------------------------------

/// The machine's root and the key the hives are under, as scratch keys.
struct Roots {
    machine_scratch: ScratchKey,
    machine: Key,
    users_scratch: ScratchKey,
    users: Key,
}

impl Roots {
    /// Both roots empty of Hole's values.
    fn new(test: &str) -> Self {
        let (machine_scratch, machine) = root(&format!("{test}-machine"));
        let (users_scratch, users) = ScratchKey::created(AREA, &format!("{test}-users"));
        Self {
            machine_scratch,
            machine,
            users_scratch,
            users,
        }
    }

    /// A hive with both values, as a sign-in loads it.
    fn load(&self, hive: &str) -> Key {
        let key = self.users.create(hive).expect("create the hive's key");
        enable(&key);
        key
    }

    /// What a sign-out does to the hive's key.
    fn unload(&self, hive: &str) {
        self.users.remove_tree(hive).expect("delete the hive's key");
    }

    /// The pass the uninstall runs, over these roots.
    fn remove(&self) -> Result<Summary, RemoveError> {
        self.remove_listing(|| subkey_names(&self.users))
    }

    fn remove_listing(&self, list: impl FnMut() -> SubkeyPass) -> Result<Summary, RemoveError> {
        remove_under(&self.machine, &self.users, NAME, list)
    }
}

/// Each missed place with its message cut at the error Windows gave, which is in the machine's language.
fn places(error: &RemoveError) -> Vec<String> {
    let place = |missed: &Missed| match missed {
        Missed::Value { key, .. } => key.clone(),
        Missed::Hive { hive, .. } => hive.clone(),
        Missed::UserListCut => missed.to_string(),
    };
    error.missed.iter().map(place).collect()
}

#[skuld::test]
fn the_machine_and_every_hive_are_cleaned() {
    let roots = Roots::new("all");
    enable(&roots.machine);
    let (a, b) = (roots.load("S-1-5-21-1"), roots.load("S-1-5-21-2"));

    let summary = roots.remove().expect("every root was reached");

    assert!(clean(&roots.machine) && clean(&a) && clean(&b));
    assert_eq!(summary, Summary { roots: 3, removed: 6 });
}

#[skuld::test]
fn a_failed_path_stops_neither_the_other_path_nor_the_other_roots_and_is_named() {
    let roots = Roots::new("denied");
    enable(&roots.machine);
    let hive = roots.load("S-1-5-21-1");
    let denied = roots.machine_scratch.child(RUN_KEY);
    denied.set_dacl(NO_SET_VALUE);

    let error = roots.remove().expect_err("a value could not be deleted");

    assert_eq!(places(&error), [format!(r"HKLM\{RUN_KEY}")]);
    assert!(
        !has(&roots.machine.open(STARTUP_APPROVED_RUN_KEY).expect("open"), NAME),
        "the other path of the failed root was cleaned"
    );
    assert!(clean(&hive), "the root after the failed one was cleaned");
    assert_eq!(
        error.summary,
        Summary { roots: 2, removed: 3 },
        "what was deleted all the same"
    );
}

#[skuld::test]
fn both_failed_paths_of_a_root_are_named() {
    let roots = Roots::new("both-denied");
    roots.load("S-1-5-21-1");
    let hive = roots.users_scratch.child("S-1-5-21-1");
    let (run, approved) = (hive.child(RUN_KEY), hive.child(STARTUP_APPROVED_RUN_KEY));
    run.set_dacl(NO_SET_VALUE);
    approved.set_dacl(NO_SET_VALUE);

    let error = roots.remove().expect_err("no value could be deleted");

    assert_eq!(
        places(&error),
        [
            format!(r"HKU\S-1-5-21-1\{RUN_KEY}"),
            format!(r"HKU\S-1-5-21-1\{STARTUP_APPROVED_RUN_KEY}")
        ]
    );
    assert_eq!(error.summary, Summary { roots: 2, removed: 0 });
}

#[skuld::test]
fn a_hive_that_cannot_be_opened_is_named_and_the_next_is_cleaned() {
    let roots = Roots::new("closed");
    roots.load("S-1-5-21-1");
    let open = roots.load("S-1-5-21-2");
    let closed = roots.users_scratch.child("S-1-5-21-1");
    closed.set_dacl(NO_READ);

    let error = roots.remove().expect_err("a hive could not be opened");

    assert_eq!(places(&error), [r"HKU\S-1-5-21-1"]);
    assert!(clean(&open));
}

#[skuld::test]
fn a_hive_loaded_while_the_pass_works_is_cleaned() {
    let roots = Roots::new("late");
    roots.load("S-1-5-21-1");
    let mut listed = 0;

    let summary = roots
        .remove_listing(|| {
            let pass = subkey_names(&roots.users);
            listed += 1;
            if listed == 1 {
                roots.load("S-1-5-21-2");
            }
            pass
        })
        .expect("every root was reached");

    assert!(clean(&roots.users.open("S-1-5-21-2").expect("open the hive")));
    assert_eq!(summary, Summary { roots: 3, removed: 4 });
}

#[skuld::test]
fn a_hive_gone_when_it_is_visited_and_back_when_it_is_listed_again_is_cleaned() {
    let roots = Roots::new("back");
    roots.load("S-1-5-21-1");
    let mut listed = 0;

    let summary = roots
        .remove_listing(|| {
            listed += 1;
            match listed {
                1 => {
                    let pass = subkey_names(&roots.users);
                    roots.unload("S-1-5-21-1");
                    pass
                }
                2 => {
                    roots.load("S-1-5-21-1");
                    subkey_names(&roots.users)
                }
                _ => subkey_names(&roots.users),
            }
        })
        .expect("every root was reached");

    assert!(clean(&roots.users.open("S-1-5-21-1").expect("open the hive")));
    assert_eq!(summary, Summary { roots: 2, removed: 2 });
}

#[skuld::test]
fn a_list_that_cannot_be_read_is_named_and_the_machine_is_cleaned() {
    let roots = Roots::new("unlisted");
    enable(&roots.machine);

    let error = roots
        .remove_listing(|| SubkeyPass::cut([]))
        .expect_err("the hives are unknown");

    assert!(clean(&roots.machine));
    assert!(matches!(error.missed.as_slice(), [Missed::UserListCut]), "{error:?}");
    assert_eq!(error.summary, Summary { roots: 1, removed: 2 });
}

#[skuld::test]
fn a_cut_list_is_named_and_the_hives_it_holds_are_cleaned() {
    let roots = Roots::new("cut");
    let hive = roots.load("S-1-5-21-1");

    let error = roots
        .remove_listing(|| SubkeyPass::cut(["S-1-5-21-1"]))
        .expect_err("a hive may be past the cut");

    assert!(clean(&hive));
    assert!(matches!(error.missed.as_slice(), [Missed::UserListCut]), "{error:?}");
    assert_eq!(error.summary, Summary { roots: 2, removed: 2 });
}

#[skuld::test]
fn a_hive_that_is_gone_when_it_is_visited_and_not_listed_again_is_no_miss() {
    let roots = Roots::new("signed-out");
    roots.load("S-1-5-21-1");
    let mut listed = 0;

    let summary = roots
        .remove_listing(|| {
            let pass = subkey_names(&roots.users);
            listed += 1;
            if listed == 1 {
                roots.unload("S-1-5-21-1");
            }
            pass
        })
        .expect("the account signed out");

    assert_eq!(summary, Summary { roots: 2, removed: 0 });
}

#[skuld::test]
fn a_hive_that_failed_and_then_is_gone_when_it_is_visited_stays_a_miss() {
    let roots = Roots::new("failed-then-gone");
    roots.load("S-1-5-21-1");
    let closed = roots.users_scratch.child("S-1-5-21-1");
    closed.set_dacl(NO_READ);
    let mut listed = 0;

    let error = roots
        .remove_listing(|| {
            let pass = subkey_names(&roots.users);
            listed += 1;
            if listed == 2 {
                closed.set_dacl(ALL_ACCESS);
                roots.unload("S-1-5-21-1");
            }
            pass
        })
        .expect_err("the hive was there and could not be opened");

    assert_eq!(places(&error), [r"HKU\S-1-5-21-1"]);
}

#[skuld::test]
fn a_hive_that_failed_and_is_reached_when_another_is_listed_is_no_miss() {
    let roots = Roots::new("failed-then-reached");
    let hive = roots.load("S-1-5-21-1");
    let closed = roots.users_scratch.child("S-1-5-21-1");
    closed.set_dacl(NO_READ);
    let mut listed = 0;

    let summary = roots
        .remove_listing(|| {
            listed += 1;
            if listed == 2 {
                closed.set_dacl(ALL_ACCESS);
                roots.load("S-1-5-21-2");
            }
            subkey_names(&roots.users)
        })
        .expect("every root was reached");

    assert!(clean(&hive));
    assert_eq!(summary, Summary { roots: 3, removed: 4 });
}

#[skuld::test]
fn a_hive_that_is_gone_on_both_visits_and_not_listed_after_them_is_no_miss() {
    let roots = Roots::new("gone-twice");
    let mut listed = 0;

    let summary = roots
        .remove_listing(|| {
            listed += 1;
            if listed < 3 {
                roots.load("S-1-5-21-1");
            }
            let pass = subkey_names(&roots.users);
            if listed < 3 {
                roots.unload("S-1-5-21-1");
            }
            pass
        })
        .expect("the account signed out");

    assert_eq!(listed, 3, "a list is read after the last visit");
    assert_eq!(summary, Summary { roots: 2, removed: 0 });
}

#[skuld::test]
fn a_hive_that_failed_and_is_not_listed_again_stays_a_miss() {
    let roots = Roots::new("failed-then-unlisted");
    roots.load("S-1-5-21-1");
    let closed = roots.users_scratch.child("S-1-5-21-1");
    closed.set_dacl(NO_READ);
    let mut listed = 0;

    let error = roots
        .remove_listing(|| {
            listed += 1;
            if listed == 2 {
                closed.set_dacl(ALL_ACCESS);
                roots.unload("S-1-5-21-1");
            }
            subkey_names(&roots.users)
        })
        .expect_err("the hive was there and could not be opened");

    assert_eq!(places(&error), [r"HKU\S-1-5-21-1"]);
}

#[skuld::test]
fn a_hive_that_is_gone_stays_a_miss_when_the_last_list_was_cut_short() {
    let roots = Roots::new("gone-cut");
    let mut lists = vec![SubkeyPass::cut([]), SubkeyPass::cut(["S-1-5-21-1"])];

    let error = roots
        .remove_listing(|| lists.pop().expect("a stated list"))
        .expect_err("the hive may be past the cut");

    assert_eq!(
        places(&error),
        [r"HKU\S-1-5-21-1".to_owned(), Missed::UserListCut.to_string()]
    );
    assert!(lists.is_empty(), "both lists were read");
}

#[skuld::test]
fn a_hive_that_is_still_listed_but_not_there_is_a_miss_and_the_pass_ends() {
    let roots = Roots::new("listed-gone");
    let mut lists: Vec<_> = (0..3).map(|_| SubkeyPass::whole(["S-1-5-21-1"])).collect();

    let error = roots
        .remove_listing(|| lists.pop().expect("the pass ends on the third list"))
        .expect_err("a listed hive was not reached");

    assert_eq!(places(&error), [r"HKU\S-1-5-21-1"]);
    assert!(lists.is_empty(), "a list is read after the last visit");
}

#[skuld::test]
fn the_hives_of_a_key_that_cannot_be_watched_are_cleaned_and_the_list_is_named() {
    let roots = Roots::new("unwatched");
    let hive = roots.load("S-1-5-21-1");
    let unwatched = CURRENT_USER
        .options()
        .access(KEY_ENUMERATE_SUB_KEYS.0)
        .open(roots.users_scratch.path())
        .expect("open to list only");

    let error = roots
        .remove_listing(|| subkey_names(&unwatched))
        .expect_err("a hive may have been passed over");

    assert!(clean(&hive));
    assert_eq!(places(&error), [Missed::UserListCut.to_string()]);
    assert_eq!(error.summary, Summary { roots: 2, removed: 2 });
}

#[skuld::test]
fn a_cut_list_is_warned_of_once() {
    let roots = Roots::new("one-warning");
    roots.load("S-1-5-21-1");
    let mut listed = 0;

    let log = captured(|| {
        let _ = roots.remove_listing(|| {
            listed += 1;
            SubkeyPass::cut(["S-1-5-21-1"])
        });
    });

    assert_eq!(listed, 2, "the first list names a new hive, so there is a second");
    assert_eq!(log.matches("WARN").count(), 1, "{log}");
}

#[skuld::test]
fn a_cut_list_that_a_whole_one_followed_is_not_warned_of() {
    let roots = Roots::new("no-warning");
    roots.load("S-1-5-21-1");
    let mut lists = vec![SubkeyPass::whole(["S-1-5-21-1"]), SubkeyPass::cut(["S-1-5-21-1"])];

    let log = captured(|| {
        let summary = roots
            .remove_listing(|| lists.pop().expect("a stated list"))
            .expect("the last list was whole");
        assert_eq!(summary, Summary { roots: 2, removed: 2 });
    });

    assert!(!log.contains("WARN"), "{log}");
    assert!(lists.is_empty(), "both lists were read");
}

#[skuld::test]
fn a_failure_reads_as_one_sentence() {
    let denied = Error::from_hresult(windows::core::HRESULT(0x8007_0005_u32 as i32));
    let expected = format!(
        r"deleted 3 start-on-login values from 4 registry roots; others may remain: HKLM\Run: {denied}; HKU\S-1-5-21-1: {denied}; the list of the hives under HKU may be incomplete"
    );

    let error = RemoveError {
        summary: Summary { roots: 4, removed: 3 },
        missed: vec![
            Missed::Value {
                key: r"HKLM\Run".into(),
                error: denied.clone(),
            },
            Missed::Hive {
                hive: r"HKU\S-1-5-21-1".into(),
                error: denied,
            },
            Missed::UserListCut,
        ],
    };

    assert_eq!(error.to_string(), expected);
}
