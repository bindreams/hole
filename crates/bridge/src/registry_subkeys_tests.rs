use super::*;

use garter::test_utils::WaitableWriter;
use garter::tracing_test::set_default_in_current_thread;

/// A subscriber capped exactly where the bridge's own default filter is — a
/// global `info`. Anything logged below that is invisible in an uninstall's
/// output.
fn capture() -> (WaitableWriter, tracing::subscriber::DefaultGuard) {
    let writer = WaitableWriter::new();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(writer.clone())
        .with_ansi(false)
        .finish();
    let guard = set_default_in_current_thread(subscriber);
    (writer, guard)
}

#[cfg(target_os = "windows")]
impl SubkeyPass {
    /// A pass stopped after `names`.
    pub(crate) fn cut<const N: usize>(names: [&str; N]) -> Self {
        Self {
            names: names.map(str::to_owned).to_vec(),
            last_read: names.map(str::to_owned).to_vec(),
            end: EnumEnd::Stopped {
                index: N as u32,
                status: 5, // ERROR_ACCESS_DENIED
            },
            unwatched: None,
        }
    }

    /// A pass that read `names` to the end.
    pub(crate) fn whole<const N: usize>(names: [&str; N]) -> Self {
        Self {
            names: names.map(str::to_owned).to_vec(),
            last_read: names.map(str::to_owned).to_vec(),
            end: EnumEnd::Exhausted,
            unwatched: None,
        }
    }

    /// This pass, over a key that Windows refused to watch with `code`.
    pub(crate) fn not_watched(self, code: i32) -> Self {
        Self {
            unwatched: Some(std::io::Error::from_raw_os_error(code)),
            ..self
        }
    }

    /// The two reads of a key that cannot be watched, both to the end: `names` together, `last_read` the second.
    pub(crate) fn unwatched<const N: usize, const L: usize>(names: [&str; N], last_read: [&str; L]) -> Self {
        Self {
            last_read: last_read.map(str::to_owned).to_vec(),
            ..Self::whole(names).not_watched(5) // ERROR_ACCESS_DENIED
        }
    }
}

/// `ERROR_KEY_DELETED`.
const KEY_DELETED: u32 = 1018;

/// A reader that answers from a scripted list, ignoring the buffer size.
fn scripted(answers: Vec<EnumAnswer>) -> impl FnMut(u32, usize) -> EnumAnswer {
    let mut answers = answers.into_iter();
    move |_index, _capacity| answers.next().expect("the driver read past the script")
}

#[skuld::test]
fn a_status_that_is_not_end_of_list_is_never_read_as_end_of_list() {
    // `KeyIterator` reads any non-zero status as end-of-list.
    for status in [
        234,  // ERROR_MORE_DATA — a name longer than the sampled maximum
        1018, // ERROR_KEY_DELETED
        5,    // ERROR_ACCESS_DENIED
        6,    // ERROR_INVALID_HANDLE
        1726, // RPC_S_CALL_FAILED
    ] {
        let answer = enum_answer(status, || "S-1-5-21-1".into());
        assert!(
            matches!(answer, EnumAnswer::TooLong | EnumAnswer::Failed(_)),
            "status {status} must not read as end-of-list: {answer:?}"
        );
    }
}

#[skuld::test]
fn each_enum_status_maps_to_its_own_cause() {
    assert_eq!(
        enum_answer(ERROR_SUCCESS, || "S-1-5-18".into()),
        EnumAnswer::Name("S-1-5-18".into())
    );
    assert_eq!(enum_answer(ERROR_MORE_DATA, || unreachable!()), EnumAnswer::TooLong);
    assert_eq!(enum_answer(ERROR_NO_MORE_ITEMS, || unreachable!()), EnumAnswer::End);
    assert_eq!(enum_answer(5, || unreachable!()), EnumAnswer::Failed(5));
}

#[skuld::test]
fn a_complete_pass_keeps_every_name_and_lost_nothing() {
    let pass = enumerate_subkeys(
        8,
        scripted(vec![
            EnumAnswer::Name("S-1-5-18".into()),
            EnumAnswer::Name("S-1-5-19".into()),
            EnumAnswer::End,
        ]),
    );

    assert_eq!(pass.names, vec!["S-1-5-18".to_owned(), "S-1-5-19".to_owned()]);
    assert_eq!(pass.last_read, pass.names);
    assert_eq!(pass.end, EnumEnd::Exhausted);
}

#[skuld::test]
fn a_pass_that_stops_on_an_error_keeps_what_it_read() {
    let pass = enumerate_subkeys(
        8,
        scripted(vec![
            EnumAnswer::Name("S-1-5-18".into()),
            EnumAnswer::Failed(KEY_DELETED),
        ]),
    );

    // Kept, not discarded: a short list still reaches more than no list at all.
    assert_eq!(pass.names, vec!["S-1-5-18".to_owned()]);
    assert_eq!(
        pass.end,
        EnumEnd::Stopped {
            index: 1,
            status: KEY_DELETED
        }
    );
}

#[skuld::test]
fn a_name_that_does_not_fit_is_reread_against_a_bigger_buffer() {
    // `RegEnumKeyExW` leaves the required size undefined on ERROR_MORE_DATA,
    // so the only way forward is a larger buffer against the SAME index —
    // never a skip, which is what the shipped iterator does with it.
    let mut seen: Vec<(u32, usize)> = Vec::new();

    let pass = enumerate_subkeys(4, |index, capacity| {
        seen.push((index, capacity));
        if capacity < 16 {
            EnumAnswer::TooLong
        } else if index == 0 {
            EnumAnswer::Name("S-1-12-1-a-very-long-entra-id-sid".into())
        } else {
            EnumAnswer::End
        }
    });

    assert_eq!(pass.names, vec!["S-1-12-1-a-very-long-entra-id-sid".to_owned()]);
    assert_eq!(
        seen.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
        vec![0, 0, 0, 1],
        "the oversized name is re-read at its own index, not skipped: {seen:?}"
    );
    assert_eq!(pass.end, EnumEnd::Exhausted, "growing a buffer is not a loss");
}

// How a pass is disclosed ---------------------------------------------------------------------------------------------

fn pass(end: EnumEnd) -> SubkeyPass {
    SubkeyPass {
        names: vec!["S-1-5-18".to_owned()],
        last_read: vec!["S-1-5-18".to_owned()],
        end,
        unwatched: None,
    }
}

#[skuld::test]
fn a_complete_pass_gives_its_names_and_says_nothing() {
    let (log, _g) = capture();

    let subkeys = pass(EnumEnd::Exhausted).disclose("HKU", "the caller's consequence");

    assert_eq!(subkeys.names, ["S-1-5-18"]);
    assert!(subkeys.cut.is_none(), "{subkeys:?}");
    assert!(
        !log.snapshot().contains("WARN"),
        "a pass that lost nothing must not cry wolf: {}",
        log.snapshot()
    );
}

#[skuld::test]
fn a_stopped_pass_gives_its_names_and_warns_with_its_cause_and_the_callers_consequence() {
    let (log, _g) = capture();

    let subkeys = pass(EnumEnd::Stopped {
        index: 1,
        status: KEY_DELETED,
    })
    .disclose("HKU", "the caller's consequence");

    assert_eq!(subkeys.names, ["S-1-5-18"]);
    assert!(
        matches!(&subkeys.cut, Some(ListCut::Stopped { index: 1, error })
            if error.raw_os_error() == Some(KEY_DELETED as i32)),
        "{subkeys:?}"
    );
    let out = log.snapshot();
    assert!(
        out.contains("WARN"),
        "a pass that stopped early warns where an uninstall's reader sees it: {out}"
    );
    for wanted in ["os error 1018", "index 1", "key=\"HKU\"", "the caller's consequence"] {
        assert!(out.contains(wanted), "the warning carries {wanted}: {out}");
    }
}

#[skuld::test]
fn a_stopped_pass_of_an_unwatched_key_warns_of_both() {
    let (log, _g) = capture();

    let subkeys = SubkeyPass {
        unwatched: Some(std::io::Error::other("no watch")),
        ..pass(EnumEnd::Stopped {
            index: 1,
            status: KEY_DELETED,
        })
    }
    .disclose("HKU", "the caller's consequence");

    assert!(
        matches!(&subkeys.cut, Some(ListCut::StoppedUnwatched { unwatched, index: 1, error })
            if error.raw_os_error() == Some(KEY_DELETED as i32) && unwatched.to_string() == "no watch"),
        "{subkeys:?}"
    );
    let out = log.snapshot();
    for wanted in ["os error 1018", "no watch"] {
        assert!(out.contains(wanted), "a warning carries {wanted}: {out}");
    }
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn the_enum_status_constants_are_the_win32_ones() {
    use windows::Win32::Foundation;

    assert_eq!(ERROR_SUCCESS, Foundation::ERROR_SUCCESS.0);
    assert_eq!(ERROR_MORE_DATA, Foundation::ERROR_MORE_DATA.0);
    assert_eq!(ERROR_NO_MORE_ITEMS, Foundation::ERROR_NO_MORE_ITEMS.0);
}

// The live registry ---------------------------------------------------------------------------------------------------

#[cfg(target_os = "windows")]
fn names(pass: SubkeyPass) -> Vec<String> {
    pass.disclose("the scratch key", "").names
}

#[cfg(target_os = "windows")]
fn scratch_with_children(test: &str) -> (crate::test_support::registry_scratch::ScratchKey, windows_registry::Key) {
    let (scratch, key) = crate::test_support::registry_scratch::ScratchKey::created("registry-subkeys", test);
    for child in ["a", "b", "c"] {
        key.create(child).expect("create");
    }
    (scratch, key)
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn the_real_pass_reads_every_subkey() {
    let (_scratch, key) = scratch_with_children("every");

    let subkeys = subkey_names(&key).disclose("the scratch key", "");

    assert!(subkeys.cut.is_none(), "{subkeys:?}");
    assert_eq!(subkeys.names, ["a", "b", "c"]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn a_subkey_lost_mid_pass_hides_no_other() {
    // With "a" gone after it was read, "b" moves to the index just read.
    let (_scratch, key) = scratch_with_children("lost");
    let mut first = true;

    let pass = unchanged_pass(&key, |index, capacity| {
        let answer = read_subkey_name(&key, index, capacity);
        if std::mem::take(&mut first) {
            key.remove_tree("a").expect("delete");
        }
        answer
    });

    assert_eq!(names(pass), ["b", "c"]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn a_subkey_lost_and_another_gained_mid_pass_hide_no_other() {
    // The count is the same before and after.
    let (_scratch, key) = scratch_with_children("lost-and-gained");
    let mut first = true;

    let pass = unchanged_pass(&key, |index, capacity| {
        let answer = read_subkey_name(&key, index, capacity);
        if std::mem::take(&mut first) {
            key.remove_tree("a").expect("delete");
            key.create("d").expect("create");
        }
        answer
    });

    assert_eq!(names(pass), ["b", "c", "d"]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn a_subkey_gained_again_before_each_of_two_equal_passes_hides_no_other() {
    // Both passes read "a", lose it and pass over "b". Only the watch tells them from a whole list.
    let (_scratch, key) = scratch_with_children("equal");
    let mut left = 2;

    let pass = unchanged_pass(&key, |index, capacity| {
        let loses = index == 0 && left > 0;
        if loses {
            left -= 1;
            key.create("a").expect("create");
        }
        let answer = read_subkey_name(&key, index, capacity);
        if loses {
            key.remove_tree("a").expect("delete");
        }
        answer
    });

    assert_eq!(names(pass), ["b", "c"]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn a_subkey_lost_mid_pass_without_a_signal_hides_no_other() {
    // Windows signals no watch of HKEY_USERS when a hive is unloaded. With "a" gone after it was read, "b" moves to the
    // index just read. The key that is watched stays as it is.
    let (_scratch, key) = scratch_with_children("lost-unsignalled");
    let mut held = vec!["a", "b", "c"];

    let pass = unchanged_pass(&key, |index, _capacity| {
        let answer = match held.get(index as usize) {
            Some(name) => EnumAnswer::Name(name.to_string()),
            None => EnumAnswer::End,
        };
        held.retain(|name| *name != "a");
        answer
    });

    assert!(pass.unwatched.is_none(), "the key is watched: {pass:?}");
    assert_eq!(names(pass), ["b", "c"]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn of_two_equal_passes_the_one_that_reached_the_end_is_the_list() {
    for stopped_read in [1, 2] {
        let (_scratch, key) = scratch_with_children("one-stopped");
        let mut read = 0;

        let pass = unchanged_pass(&key, |index, capacity| {
            read += usize::from(index == 0);
            match read_subkey_name(&key, index, capacity) {
                EnumAnswer::End if read == stopped_read => EnumAnswer::Failed(KEY_DELETED),
                answer => answer,
            }
        });

        let subkeys = pass.disclose("the scratch key", "");
        assert!(subkeys.cut.is_none(), "read {stopped_read} stopped: {subkeys:?}");
        assert_eq!(subkeys.names, ["a", "b", "c"]);
    }
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn of_the_two_passes_of_an_unwatched_key_one_that_reached_the_end_is_the_end() {
    use windows::Win32::System::Registry::KEY_ENUMERATE_SUB_KEYS;

    let (scratch, _) = scratch_with_children("unwatched-one-stopped");
    let key = windows_registry::CURRENT_USER
        .options()
        .access(KEY_ENUMERATE_SUB_KEYS.0)
        .open(scratch.path())
        .expect("open to list only");
    let stopped = EnumEnd::Stopped {
        index: 3,
        status: KEY_DELETED,
    };
    for (stopped_reads, end) in [
        (vec![1], EnumEnd::Exhausted),
        (vec![2], EnumEnd::Exhausted),
        (vec![1, 2], stopped),
    ] {
        let mut read = 0;

        let pass = unchanged_pass(&key, |index, capacity| {
            read += usize::from(index == 0);
            match read_subkey_name(&key, index, capacity) {
                EnumAnswer::End if stopped_reads.contains(&read) => EnumAnswer::Failed(KEY_DELETED),
                answer => answer,
            }
        });

        assert!(pass.unwatched.is_some(), "precondition: the key cannot be watched");
        assert_eq!(pass.end, end, "reads {stopped_reads:?} stopped");
        assert_eq!(names(pass), ["a", "b", "c"]);
    }
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn a_name_the_second_read_of_an_unwatched_key_stopped_before_is_still_in_the_last_read() {
    use windows::Win32::System::Registry::KEY_ENUMERATE_SUB_KEYS;

    let (scratch, _) = scratch_with_children("unwatched-second-stopped");
    let key = windows_registry::CURRENT_USER
        .options()
        .access(KEY_ENUMERATE_SUB_KEYS.0)
        .open(scratch.path())
        .expect("open to list only");
    let (end, stopped) = (|| EnumAnswer::End, || EnumAnswer::Failed(KEY_DELETED));
    type Read = (&'static [&'static str], fn() -> EnumAnswer);
    let rows: [(Read, Read, &[&str]); 5] = [
        ((&["a", "b"], end), (&["b", "c"], end), &["b", "c"]),
        ((&["a", "b"], stopped), (&["b", "c"], end), &["b", "c"]),
        ((&["a", "b"], end), (&["c"], stopped), &["a", "b", "c"]),
        ((&["a", "b"], stopped), (&["c"], stopped), &["a", "b", "c"]),
        ((&["a", "b"], end), (&[], stopped), &["a", "b"]),
    ];
    for (first, second, last_read) in rows {
        let mut read = 0;

        let pass = unchanged_pass(&key, |index, _capacity| {
            read += usize::from(index == 0);
            let (names, last) = if read == 1 { first } else { second };
            match names.get(index as usize) {
                Some(name) => EnumAnswer::Name(name.to_string()),
                None => last(),
            }
        });

        assert!(pass.unwatched.is_some(), "precondition: the key cannot be watched");
        assert_eq!(read, 2, "precondition: two reads");
        assert_eq!(
            pass.last_read,
            last_read,
            "reads {:?} and {:?}",
            (first.0, first.1()),
            (second.0, second.1())
        );
    }
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn a_subkey_gained_behind_the_reader_is_read() {
    let (_scratch, key) = scratch_with_children("gained");
    let mut first = true;

    let pass = unchanged_pass(&key, |index, capacity| {
        let answer = read_subkey_name(&key, index, capacity);
        if std::mem::take(&mut first) {
            key.create("0").expect("create");
        }
        answer
    });

    assert_eq!(names(pass), ["0", "a", "b", "c"]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn the_real_pass_reads_the_hives_that_are_always_loaded() {
    let hives = names(subkey_names(windows_registry::USERS));

    for wanted in [".DEFAULT", "S-1-5-18"] {
        assert!(hives.iter().any(|n| n == wanted), "{wanted} is among {hives:?}");
    }
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn a_key_that_cannot_be_watched_gives_its_names_as_a_list_cut_short() {
    use windows::Win32::System::Registry::KEY_ENUMERATE_SUB_KEYS;

    // RegNotifyChangeKeyValue refuses a key that is not open for KEY_NOTIFY.
    let (scratch, writable) = scratch_with_children("unwatched");
    let key = windows_registry::CURRENT_USER
        .options()
        .access(KEY_ENUMERATE_SUB_KEYS.0)
        .open(scratch.path())
        .expect("open to list only");
    let (log, _g) = capture();

    let subkeys = subkey_names(&key).disclose("HKU", "the caller's consequence");

    assert_eq!(subkeys.names, ["a", "b", "c"]);
    assert!(
        matches!(&subkeys.cut, Some(ListCut::Unwatched(error)) if error.raw_os_error() == Some(5)),
        "Windows' refusal, access denied: {subkeys:?}"
    );
    let out = log.snapshot();
    for wanted in ["WARN", "key=\"HKU\"", "the caller's consequence"] {
        assert!(out.contains(wanted), "the warning carries {wanted}: {out}");
    }

    // Its two reads differ: each has a name the other lacks.
    let mut first = true;
    let pass = unchanged_pass(&key, |index, capacity| {
        let answer = read_subkey_name(&key, index, capacity);
        if answer == EnumAnswer::End && std::mem::take(&mut first) {
            writable.remove_tree("a").expect("delete");
            writable.create("d").expect("create");
        }
        answer
    });
    assert_eq!(pass.last_read, ["b", "c", "d"]);
    let subkeys = pass.disclose("HKU", "the caller's consequence");

    assert_eq!(
        subkeys.names,
        ["a", "b", "c", "d"],
        "the names of both reads, each once"
    );
    assert!(
        matches!(&subkeys.cut, Some(ListCut::Unwatched(error)) if error.raw_os_error() == Some(5)),
        "Windows' refusal, access denied: {subkeys:?}"
    );
}
