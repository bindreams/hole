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
fn assert_removed(removals: &[WindowsResult<bool>], removed: usize) {
    assert_eq!(removed_count(removals), removed);
    assert!(removals.iter().all(Result::is_ok), "{removals:?}");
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

/// What a hive's owner can make the uninstall do by a registry link at either path: delete Hole's value in the key the
/// link names.
#[skuld::test]
fn through_a_registry_link_only_the_value_is_deleted() {
    for path in PATHS {
        let (scratch, key) = ScratchKey::created(AREA, "link-root");
        let (parent, _) = path.rsplit_once('\\').expect("a path of more than one key");
        key.create(parent).expect("create the link's parent");
        let (target_scratch, target) = ScratchKey::created(AREA, "link-target");
        target.set_string(NAME, "Hole's").expect("set");
        target.set_string("Other", "another's").expect("set");
        target
            .create("child")
            .and_then(|child| child.set_string(NAME, "a child's"))
            .expect("set");
        let link = scratch.link(path, &target_scratch);
        assert!(
            has(&key.open(path).expect("open through the link"), "Other"),
            "precondition: the link leads to the target"
        );

        let removals = remove_from_root(&key, NAME);

        assert_removed(&removals, 1);
        assert!(link.exists(), "{path}: the link");
        let target = CURRENT_USER.open(target_scratch.path()).expect("the target key");
        assert!(!has(&target, NAME), "{path}: the target's value of the name");
        assert_eq!(
            target.get_string("Other").expect("the target's other value"),
            "another's"
        );
        let child = target.open("child").expect("the target's subkey");
        assert_eq!(child.get_string(NAME).expect("the subkey's value"), "a child's");
    }
}

#[skuld::test]
fn both_paths_of_a_root_deleted_after_it_was_opened_are_gone() {
    let (scratch, key) = root("deleted");
    CURRENT_USER.remove_tree(scratch.path()).expect("delete the root");

    for removal in remove_from_root(&key, NAME) {
        let error = removal.expect_err("the root is deleted");
        assert!(gone(&error), "{error:?}");
    }
}

#[skuld::test]
fn a_denied_path_failed() {
    let (scratch, key) = root("denied-not-gone");
    let run = scratch.child(RUN_KEY);
    run.set_dacl(NO_SET_VALUE);

    assert_eq!(remove_from_root(&key, NAME), [Err(win32(DENIED)), Ok(false)]);
    assert!(!gone(&win32(DENIED)));
}

// Passes over the hives -----------------------------------------------------------------------------------------------

const NOT_FOUND: u32 = 2;
const DENIED: u32 = 5;
const KEY_DELETED: u32 = 1018;

fn win32(code: u32) -> Error {
    Error::from_hresult(windows::Win32::Foundation::WIN32_ERROR(code).to_hresult())
}

/// The visit that ended as `ends` says. A hive that opened, path by path: cleaned (`c`), gone (`g`), denied (`d`) or
/// failed for another reason (`x`). One that did not open: `gone`, or `denied`.
fn visit(ends: &str) -> Visit {
    let end = |end| match end {
        'c' => Ok(true),
        'g' => Err(win32(KEY_DELETED)),
        'd' => Err(win32(DENIED)),
        'x' => Err(win32(87)), // ERROR_INVALID_PARAMETER
        _ => panic!("no such end: {end}"),
    };
    match ends {
        "gone" => Err(win32(NOT_FOUND)),
        "denied" => Err(win32(DENIED)),
        _ => {
            let ends: Vec<_> = ends.chars().map(end).collect();
            Ok(ends.try_into().expect("one end for each path"))
        }
    }
}

/// After the names of a list: the reading stopped there.
const STOPPED: &str = "...";

/// One pass: the hives the list names, and each hive visited then with how its visit ended.
type Scripted = (&'static [&'static str], &'static [(&'static str, &'static str)]);

/// [`Passes::step`] with the list that `list` states.
fn step(passes: &mut Passes, list: &[&str], visit: impl FnMut(&str) -> Visit) -> bool {
    let names = list.iter().filter(|name| **name != STOPPED);
    let names: Vec<_> = names.map(|name| name.to_string()).collect();
    let end = match list.contains(&STOPPED) {
        true => EnumEnd::Stopped {
            index: names.len() as u32,
            status: DENIED,
        },
        false => EnumEnd::Exhausted,
    };
    let list = List {
        names: &names,
        last_read: &names,
        end: &end,
    };
    passes.step(list, visit)
}

/// Steps through `script`, each pass of which must visit exactly the stated hives. Its last list must be the last.
#[track_caller]
fn passes(script: &[Scripted], last: &[&str]) -> Passes {
    let mut passes = Passes::default();
    for (n, (list, visits)) in script.iter().enumerate() {
        let mut stated = visits.iter();
        let another = step(&mut passes, list, |hive| {
            let (expected, ends) = stated.next().expect("a stated visit");
            assert_eq!(hive, *expected, "pass {n}");
            visit(ends)
        });
        assert!(another, "list {n} is not the last: {script:?}");
        assert_eq!(stated.len(), 0, "every stated visit of pass {n} was made: {script:?}");
    }
    let another = step(&mut passes, last, |hive| {
        panic!("{hive} visited after the last pass: {script:?}")
    });
    assert!(!another, "{last:?} is the last list: {script:?}");
    passes
}

/// Each missed place, with the code Windows gave, if any.
fn reasons(missed: Vec<Missed>) -> Vec<(String, Option<Error>)> {
    let reason = |missed| match missed {
        Missed::Value { key, error } => (key, Some(error)),
        Missed::Hive { key, error } => (key, Some(error)),
        Missed::GoneHive { key } => (key, None),
        Missed::UserListCut(_) => unreachable!("no visit gives this"),
    };
    missed.into_iter().map(reason).collect()
}

#[skuld::test]
fn what_the_passes_visit_where_they_end_and_what_they_miss() {
    /// The passes, the last list, and what is missed: a hive, or a hive and its path, and Windows' code.
    type Case = (
        &'static [Scripted],
        &'static [&'static str],
        &'static [(&'static str, &'static str, u32)],
    );
    const R: &str = RUN_KEY;
    const S: &str = STARTUP_APPROVED_RUN_KEY;
    /// The whole hive.
    const H: &str = "";
    /// Windows gave no reason.
    const NONE: u32 = 0;
    let cases: &[Case] = &[
        // Nothing is listed.
        (&[], &[], &[]),
        // Everything is cleaned at once, or an account signs out.
        (&[(&["A"], &[("A", "cc")]), (&["A"], &[])], &["A"], &[]),
        (&[(&["A"], &[("A", "cc")]), (&[], &[])], &[], &[]),
        (&[(&["A"], &[("A", "gone")]), (&[], &[("A", "gone")])], &[], &[]),
        (&[(&["A"], &[("A", "cg")]), (&[], &[("A", "gone")])], &[], &[]),
        // A hive twice in one list.
        (&[(&["A", "A"], &[("A", "cc")]), (&["A"], &[])], &["A"], &[]),
        // A hive that fails stays listed: a path, both, or all of it.
        (
            &[(&["A"], &[("A", "cd")]), (&["A"], &[("A", "cd")])],
            &["A"],
            &[("A", S, 5)],
        ),
        (
            &[(&["A"], &[("A", "dx")]), (&["A"], &[("A", "dx")])],
            &["A"],
            &[("A", R, 5), ("A", S, 87)],
        ),
        (
            &[(&["A"], &[("A", "denied")]), (&["A"], &[("A", "denied")])],
            &["A"],
            &[("A", H, 5)],
        ),
        // A failure is kept when its hive goes, and cleared when another visit cleans it, listed or not.
        (
            &[(&["A"], &[("A", "denied")]), (&[], &[("A", "gone")])],
            &[],
            &[("A", H, 5)],
        ),
        (
            &[(&["A"], &[("A", "dg")]), (&[], &[("A", "gone")])],
            &[],
            &[("A", R, 5)],
        ),
        (
            &[(&["A"], &[("A", "denied")]), (&[], &[("A", "cc")]), (&[], &[])],
            &[],
            &[],
        ),
        (
            &[(&["A"], &[("A", "dd")]), (&["A"], &[("A", "cc")]), (&["A"], &[])],
            &["A"],
            &[],
        ),
        // The last failure of a path is its reason, and one after it was cleaned is none.
        (
            &[(&["A"], &[("A", "dd")]), (&["A"], &[("A", "xd")])],
            &["A"],
            &[("A", R, 87), ("A", S, 5)],
        ),
        (
            &[(&["A"], &[("A", "denied")]), (&["A"], &[("A", "xg")])],
            &["A"],
            &[("A", R, 87), ("A", S, 5)],
        ),
        (
            &[(&["A"], &[("A", "cd")]), (&["A"], &[("A", "dc")]), (&["A"], &[])],
            &["A"],
            &[],
        ),
        // A hive in the last list that was gone on every visit, at once or after another made progress, or in part.
        (
            &[(&["A"], &[("A", "gone")]), (&["A"], &[("A", "gone")])],
            &["A"],
            &[("A", H, NONE)],
        ),
        (
            &[(&["A"], &[("A", "cg")]), (&["A"], &[("A", "gone")])],
            &["A"],
            &[("A", S, NONE)],
        ),
        (
            &[(&["A"], &[("A", "dg")]), (&["A"], &[("A", "gone")])],
            &["A"],
            &[("A", R, 5), ("A", S, NONE)],
        ),
        // A hive gone, then back while there is progress.
        (
            &[(&["A"], &[("A", "gone")]), (&["A"], &[("A", "cc")]), (&["A"], &[])],
            &["A"],
            &[],
        ),
        // A hive that a list lacks and the next one names: gone before, failed before, cleaned in part, failing again.
        (
            &[
                (&["A"], &[("A", "gone")]),
                (&[], &[("A", "gone")]),
                (&["A"], &[("A", "cc")]),
                (&["A"], &[]),
            ],
            &["A"],
            &[],
        ),
        (
            &[
                (&["A"], &[("A", "denied")]),
                (&[], &[("A", "gone")]),
                (&["A"], &[("A", "cc")]),
                (&["A"], &[]),
            ],
            &["A"],
            &[],
        ),
        (
            &[
                (&["A"], &[("A", "cg")]),
                (&[], &[("A", "gone")]),
                (&["A"], &[("A", "gc")]),
                (&["A"], &[]),
            ],
            &["A"],
            &[],
        ),
        (
            &[
                (&["A"], &[("A", "denied")]),
                (&[], &[("A", "gone")]),
                (&["A"], &[("A", "denied")]),
                (&["A"], &[("A", "denied")]),
            ],
            &["A"],
            &[("A", H, 5)],
        ),
        // A cleaned hive that a list lacks and the next one names.
        (&[(&["A"], &[("A", "cc")]), (&[], &[])], &["A"], &[]),
        // A list that stopped early is no sign that a hive it does not name went.
        (
            &[(&["A"], &[("A", "denied")]), (&[STOPPED], &[("A", "denied")])],
            &["A"],
            &[("A", H, 5)],
        ),
        // Nor that a hive the list before it lacked was loaded by then.
        (
            &[
                (&["A", "B"], &[("A", "gone"), ("B", "dd")]),
                (&["B"], &[("A", "gone"), ("B", "cd")]),
                (&["B", STOPPED], &[("A", "gone"), ("B", "gd")]),
                (&["A", "B"], &[("A", "cc"), ("B", "gd")]),
                (&["A", "B"], &[("B", "gd")]),
            ],
            &["A", "B"],
            &[("B", S, 5)],
        ),
        // If the last list stopped early, a hive that any list named may still be loaded.
        (
            &[(&["A"], &[("A", "gone")]), (&[], &[("A", "gone")])],
            &[STOPPED],
            &[("A", H, NONE)],
        ),
        // A sign-in during the last pass's visits, or after a pass with none.
        (
            &[
                (&["A"], &[("A", "denied")]),
                (&["A"], &[("A", "denied")]),
                (&["A", "B"], &[("A", "denied"), ("B", "cc")]),
                (&["A", "B"], &[("A", "denied")]),
            ],
            &["A", "B"],
            &[("A", H, 5)],
        ),
        (
            &[
                (&["A"], &[("A", "cc")]),
                (&["A"], &[]),
                (&["A", "B"], &[("B", "cc")]),
                (&["A", "B"], &[]),
            ],
            &["A", "B"],
            &[],
        ),
        // A sign-in while a hive that failed signs out: the number of hives listed stays the same.
        (
            &[
                (&["A"], &[("A", "denied")]),
                (&["B"], &[("A", "gone"), ("B", "cc")]),
                (&["B"], &[("A", "gone")]),
            ],
            &["B"],
            &[("A", H, 5)],
        ),
        // Permissions alternate, with a path to clean and without.
        (
            &[
                (&["A"], &[("A", "denied")]),
                (&["A"], &[("A", "dc")]),
                (&["A"], &[("A", "denied")]),
            ],
            &["A"],
            &[("A", R, 5)],
        ),
        (
            &[(&["A"], &[("A", "denied")]), (&["A"], &[("A", "dd")])],
            &["A"],
            &[("A", R, 5), ("A", S, 5)],
        ),
        // One hive cleans a path while another keeps failing.
        (
            &[
                (&["A", "B"], &[("A", "dd"), ("B", "dd")]),
                (&["A", "B"], &[("A", "dd"), ("B", "cd")]),
                (&["A", "B"], &[("A", "dd"), ("B", "cc")]),
                (&["A", "B"], &[("A", "dd")]),
            ],
            &["A", "B"],
            &[("A", R, 5), ("A", S, 5)],
        ),
    ];
    for (script, last, missed) in cases {
        let places = reasons(passes(script, last).missed());

        let missed: Vec<_> = missed
            .iter()
            .map(|(hive, path, code)| {
                let place = match *path {
                    H => format!(r"HKU\{hive}"),
                    _ => format!(r"HKU\{hive}\{path}"),
                };
                (place, (*code != NONE).then(|| win32(*code)))
            })
            .collect();
        assert_eq!(places, missed, "{script:?}, then {last:?}");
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

    /// Fails when a list is asked for after the last that any test here needs: passes that do not end would hang.
    fn remove_listing(&self, mut list: impl FnMut() -> SubkeyPass) -> Result<Summary, RemoveError> {
        const MOST_LISTS: usize = 5;
        let mut listed = 0;
        remove_under(&self.machine, &self.users, NAME, || {
            listed += 1;
            assert!(listed <= MOST_LISTS, "the passes do not end");
            list()
        })
    }
}

/// How a failure names a list that is cut.
const USER_LIST_CUT: &str = "the list of the hives under HKU may be incomplete";

/// Each missed place: its message up to the reason, which may be in the machine's language.
fn places(error: &RemoveError) -> Vec<String> {
    let messages = error.missed.iter().map(Missed::to_string);
    messages
        .map(|message| message.split(": ").next().unwrap_or_default().to_owned())
        .collect()
}

/// Both paths of `hive`, as a failure names them.
fn both_paths(hive: &str) -> [String; 2] {
    [RUN_KEY, STARTUP_APPROVED_RUN_KEY].map(|path| format!(r"HKU\{hive}\{path}"))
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

    assert_eq!(places(&error), both_paths("S-1-5-21-1"));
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
    assert!(
        matches!(error.missed.as_slice(), [Missed::UserListCut(ListCut::Stopped { .. })]),
        "{error:?}"
    );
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
    assert!(
        matches!(error.missed.as_slice(), [Missed::UserListCut(ListCut::Stopped { .. })]),
        "{error:?}"
    );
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
fn a_hive_that_stays_listed_and_is_gone_on_every_visit_is_a_miss() {
    let roots = Roots::new("gone-twice");

    let error = roots
        .remove_listing(|| SubkeyPass::whole(["S-1-5-21-1"]))
        .expect_err("the last list names the hive");

    assert_eq!(places(&error), [r"HKU\S-1-5-21-1"]);
    assert_eq!(error.summary, Summary { roots: 2, removed: 0 });
}

#[skuld::test]
fn a_hive_gone_on_every_visit_and_back_in_the_list_after_is_cleaned() {
    let roots = Roots::new("back-last");
    roots.load("S-1-5-21-1");
    let mut listed = 0;

    let summary = roots
        .remove_listing(|| {
            listed += 1;
            if listed == 3 {
                roots.load("S-1-5-21-1");
            }
            let pass = subkey_names(&roots.users);
            if listed == 1 {
                roots.unload("S-1-5-21-1");
            }
            pass
        })
        .expect("every root was reached");

    assert!(clean(&roots.users.open("S-1-5-21-1").expect("open the hive")));
    assert_eq!(summary, Summary { roots: 2, removed: 2 });
}

#[skuld::test]
fn a_hive_that_failed_and_went_and_is_back_in_the_list_after_is_cleaned() {
    let roots = Roots::new("failed-back");
    roots.load("S-1-5-21-1");
    let closed = roots.users_scratch.child("S-1-5-21-1");
    closed.set_dacl(NO_READ);
    let mut listed = 0;

    let summary = roots
        .remove_listing(|| {
            listed += 1;
            match listed {
                2 => {
                    closed.set_dacl(ALL_ACCESS);
                    roots.unload("S-1-5-21-1");
                }
                3 => {
                    roots.load("S-1-5-21-1");
                }
                _ => {}
            }
            subkey_names(&roots.users)
        })
        .expect("every root was reached");

    assert!(clean(&roots.users.open("S-1-5-21-1").expect("open the hive")));
    assert_eq!(summary, Summary { roots: 2, removed: 2 });
}

#[skuld::test]
fn a_loaded_hive_that_only_the_first_read_of_an_unwatched_list_names_is_cleaned() {
    let roots = Roots::new("unwatched-first-read");
    let hive = roots.load("S-1-5-21-1");

    let error = roots
        .remove_listing(|| SubkeyPass::unwatched(["S-1-5-21-1"], []))
        .expect_err("a hive may have been passed over");

    assert!(clean(&hive));
    assert_eq!(places(&error), [USER_LIST_CUT]);
}

/// The second read of a list that could not be watched lacks the hive, and the list after names it.
#[skuld::test]
fn a_hive_lost_between_the_two_reads_of_an_unwatched_list_and_back_in_the_list_after_is_cleaned() {
    let roots = Roots::new("unwatched-back");
    let mut listed = 0;

    let summary = roots
        .remove_listing(|| {
            listed += 1;
            match listed {
                2 => SubkeyPass::unwatched(["S-1-5-21-1"], []),
                3 => {
                    roots.load("S-1-5-21-1");
                    SubkeyPass::whole(["S-1-5-21-1"])
                }
                _ => SubkeyPass::whole(["S-1-5-21-1"]),
            }
        })
        .expect("every root was reached");

    assert!(clean(&roots.users.open("S-1-5-21-1").expect("open the hive")));
    assert_eq!(summary, Summary { roots: 2, removed: 2 });
}

#[skuld::test]
fn a_hive_that_fails_and_that_every_second_list_stops_before_ends_the_passes() {
    let roots = Roots::new("failed-stopped-before");
    roots.load("S-1-5-21-1");
    let closed = roots.users_scratch.child("S-1-5-21-1");
    closed.set_dacl(NO_READ);
    let mut listed = 0;

    let error = roots
        .remove_listing(|| {
            listed += 1;
            assert!(listed <= 3, "the second pass cleaned nothing, and no hive was loaded");
            match listed {
                2 => SubkeyPass::cut([]),
                _ => SubkeyPass::whole(["S-1-5-21-1"]),
            }
        })
        .expect_err("the hive could not be opened");

    assert_eq!(places(&error), [r"HKU\S-1-5-21-1"]);
}

#[skuld::test]
fn a_hive_that_was_gone_and_that_the_last_list_stopped_before_is_a_miss() {
    let roots = Roots::new("gone-stopped-before");
    let mut listed = 0;

    let error = roots
        .remove_listing(|| {
            listed += 1;
            match listed {
                1 => SubkeyPass::whole(["S-1-5-21-1"]),
                2 => SubkeyPass::whole([]),
                _ => SubkeyPass::cut([]),
            }
        })
        .expect_err("the hive may be loaded past the stop");

    assert_eq!(places(&error), [r"HKU\S-1-5-21-1", USER_LIST_CUT]);
}

#[skuld::test]
fn the_failure_says_why_the_list_is_cut() {
    let roots = Roots::new("cut-causes");
    let stopped = std::io::Error::from_raw_os_error(5).to_string();
    let unwatched = std::io::Error::from_raw_os_error(6).to_string();
    type Row<'a> = (fn() -> SubkeyPass, &'a [&'a str]);
    let rows: [Row; 3] = [
        (|| SubkeyPass::cut(["S-1-5-21-1"]), &["index 1", &stopped]),
        (|| SubkeyPass::whole([]).not_watched(6), &[&unwatched]),
        (
            || SubkeyPass::cut(["S-1-5-21-1"]).not_watched(6),
            &["index 1", &stopped, &unwatched],
        ),
    ];
    for (list, causes) in rows {
        let text = roots.remove_listing(list).expect_err("the list is cut").to_string();

        for cause in causes {
            assert_eq!(text.matches(cause).count(), 1, "{cause:?} in: {text}");
        }
    }
}

#[skuld::test]
fn a_hive_loaded_during_the_visits_that_clean_nothing_is_cleaned() {
    let roots = Roots::new("late-last");
    roots.load("S-1-5-21-1");
    let closed = roots.users_scratch.child("S-1-5-21-1");
    closed.set_dacl(NO_READ);
    let mut listed = 0;

    let error = roots
        .remove_listing(|| {
            let pass = subkey_names(&roots.users);
            listed += 1;
            if listed == 2 {
                roots.load("S-1-5-21-2");
            }
            pass
        })
        .expect_err("a hive could not be opened");

    assert!(clean(&roots.users.open("S-1-5-21-2").expect("open the hive")));
    assert_eq!(places(&error), [r"HKU\S-1-5-21-1"]);
}

#[skuld::test]
fn a_hive_whose_permissions_alternate_ends_the_passes_once_nothing_new_is_cleaned() {
    let roots = Roots::new("alternating");
    roots.load("S-1-5-21-1");
    let hive = roots.users_scratch.child("S-1-5-21-1");
    let run = hive.child(RUN_KEY);
    run.set_dacl(NO_SET_VALUE);
    let mut listed = 0;

    let error = roots
        .remove_listing(|| {
            listed += 1;
            assert!(
                listed <= 4,
                "the third pass cleaned nothing new, so the fourth list is the last"
            );
            hive.set_dacl(if listed % 2 == 1 { NO_READ } else { ALL_ACCESS });
            SubkeyPass::whole(["S-1-5-21-1"])
        })
        .expect_err("a value could not be deleted");

    assert_eq!(listed, 4);
    assert_eq!(
        places(&error),
        [format!(r"HKU\S-1-5-21-1\{RUN_KEY}")],
        "the other path was cleaned"
    );
    assert_eq!(error.summary, Summary { roots: 2, removed: 1 });
}

#[skuld::test]
fn a_failed_hive_that_stays_listed_is_visited_twice() {
    let roots = Roots::new("failed-twice");
    roots.load("S-1-5-21-1");
    let closed = roots.users_scratch.child("S-1-5-21-1");
    closed.set_dacl(NO_READ);
    let mut listed = 0;

    let error = roots
        .remove_listing(|| {
            listed += 1;
            SubkeyPass::whole(["S-1-5-21-1"])
        })
        .expect_err("the hive could not be opened");

    assert_eq!(places(&error), [r"HKU\S-1-5-21-1"]);
    assert_eq!(listed, 3, "the list read after the second visit is the last");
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
fn a_list_that_is_cut_short_after_a_whole_one_is_read_again() {
    let roots = Roots::new("cut-between");
    roots.load("S-1-5-21-1");
    let mut listed = 0;

    let summary = roots
        .remove_listing(|| {
            listed += 1;
            match listed {
                2 => SubkeyPass::cut(["S-1-5-21-1"]),
                _ => SubkeyPass::whole(["S-1-5-21-1"]),
            }
        })
        .expect("the last list was whole");

    assert_eq!(summary, Summary { roots: 2, removed: 2 });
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
    assert_eq!(places(&error), [USER_LIST_CUT]);
    assert_eq!(error.summary, Summary { roots: 2, removed: 2 });
}

/// A hive in the first of the two reads of a key that cannot be watched, gone by the second and by its visit, belongs
/// to an account that signed out. One in the second read that is gone by its visit is a miss, as in any list.
#[skuld::test]
fn a_hive_only_the_first_read_of_an_unwatched_list_names_and_gone_when_it_is_visited_is_no_miss() {
    let roots = Roots::new("unwatched-signed-out");

    let error = roots
        .remove_listing(|| SubkeyPass::unwatched(["S-1-5-21-1", "S-1-5-21-2"], ["S-1-5-21-2"]))
        .expect_err("a hive may have been passed over");

    assert_eq!(places(&error), [r"HKU\S-1-5-21-2", USER_LIST_CUT]);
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

    assert_eq!(
        listed, 3,
        "the list read after a pass that cleaned nothing new is the last"
    );
    assert_eq!(log.matches("WARN").count(), 1, "{log}");
}

#[skuld::test]
fn a_cut_list_that_a_whole_one_followed_is_not_warned_of() {
    let roots = Roots::new("no-warning");
    roots.load("S-1-5-21-1");
    let mut lists = vec![
        SubkeyPass::whole(["S-1-5-21-1"]),
        SubkeyPass::whole(["S-1-5-21-1"]),
        SubkeyPass::cut(["S-1-5-21-1"]),
    ];

    let log = captured(|| {
        let summary = roots
            .remove_listing(|| lists.pop().expect("a stated list"))
            .expect("the last list was whole");
        assert_eq!(summary, Summary { roots: 2, removed: 2 });
    });

    assert!(!log.contains("WARN"), "{log}");
    assert!(lists.is_empty(), "every list was read");
}

#[skuld::test]
fn a_failure_reads_as_one_sentence() {
    let denied = Error::from_hresult(windows::core::HRESULT(0x8007_0005_u32 as i32));
    let expected = format!(
        r"deleted 3 start-on-login values from 4 registry roots; others may remain: HKLM\Run: {denied}; HKU\S-1-5-21-1\Run: {denied}; HKU\S-1-5-21-2: the hive could not be opened: {denied}; HKU\S-1-5-21-3: the hive was listed as loaded, but not loaded when it was visited; the list of the hives under HKU may be incomplete: the key could not be watched: no watch"
    );

    let error = RemoveError {
        summary: Summary { roots: 4, removed: 3 },
        missed: vec![
            Missed::Value {
                key: r"HKLM\Run".into(),
                error: denied.clone(),
            },
            Missed::Value {
                key: r"HKU\S-1-5-21-1\Run".into(),
                error: denied.clone(),
            },
            Missed::Hive {
                key: r"HKU\S-1-5-21-2".into(),
                error: denied,
            },
            Missed::GoneHive {
                key: r"HKU\S-1-5-21-3".into(),
            },
            Missed::UserListCut(ListCut::Unwatched(std::io::Error::other("no watch"))),
        ],
    };

    assert_eq!(error.to_string(), expected);
}
