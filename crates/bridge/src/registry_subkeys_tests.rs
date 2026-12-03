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
            end: EnumEnd::Stopped {
                index: N as u32,
                error: "a stated error".to_owned(),
            },
            unwatched: None,
        }
    }

    /// A pass that read `names` to the end.
    pub(crate) fn whole<const N: usize>(names: [&str; N]) -> Self {
        Self {
            names: names.map(str::to_owned).to_vec(),
            end: EnumEnd::Exhausted,
            unwatched: None,
        }
    }
}

/// A reader that answers from a scripted list, ignoring the buffer size.
fn scripted(answers: Vec<EnumAnswer>) -> impl FnMut(u32, usize) -> EnumAnswer {
    let mut answers = answers.into_iter();
    move |_index, _capacity| answers.next().expect("the driver read past the script")
}

#[skuld::test]
fn a_status_that_is_not_end_of_list_is_never_read_as_end_of_list() {
    // The `windows-registry` `KeyIterator` defect this enumeration replaces:
    // any non-zero `RegEnumKeyExW` status ends its iteration as if it were a
    // normal end-of-list, behind a `debug_assert_eq!` that ships compiled out.
    for status in [
        234,  // ERROR_MORE_DATA — a name longer than the sampled maximum
        1018, // ERROR_KEY_DELETED
        5,    // ERROR_ACCESS_DENIED
        6,    // ERROR_INVALID_HANDLE
        1726, // RPC_S_CALL_FAILED
    ] {
        let answer = enum_answer(status, || "S-1-5-21-1".into(), || format!("status {status}"));
        assert!(
            matches!(answer, EnumAnswer::TooLong | EnumAnswer::Failed(_)),
            "status {status} must not read as end-of-list: {answer:?}"
        );
    }
}

#[skuld::test]
fn each_enum_status_maps_to_its_own_cause() {
    assert_eq!(
        enum_answer(ERROR_SUCCESS, || "S-1-5-18".into(), || "unused".into()),
        EnumAnswer::Name("S-1-5-18".into())
    );
    assert_eq!(
        enum_answer(ERROR_MORE_DATA, || unreachable!(), || "unused".into()),
        EnumAnswer::TooLong
    );
    assert_eq!(
        enum_answer(ERROR_NO_MORE_ITEMS, || unreachable!(), || "unused".into()),
        EnumAnswer::End
    );
    assert_eq!(
        enum_answer(5, || unreachable!(), || "denied".into()),
        EnumAnswer::Failed("denied".into())
    );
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
    assert_eq!(pass.end, EnumEnd::Exhausted);
}

#[skuld::test]
fn a_pass_that_stops_on_an_error_keeps_what_it_read() {
    let pass = enumerate_subkeys(
        8,
        scripted(vec![
            EnumAnswer::Name("S-1-5-18".into()),
            EnumAnswer::Failed("ERROR_KEY_DELETED".into()),
        ]),
    );

    // Kept, not discarded: a short list still reaches more than no list at all.
    assert_eq!(pass.names, vec!["S-1-5-18".to_owned()]);
    assert_eq!(
        pass.end,
        EnumEnd::Stopped {
            index: 1,
            error: "ERROR_KEY_DELETED".into()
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
        end,
        unwatched: None,
    }
}

#[skuld::test]
fn a_complete_pass_gives_its_names_and_says_nothing() {
    let (log, _g) = capture();

    let subkeys = pass(EnumEnd::Exhausted).disclose("HKU", "the caller's consequence");

    assert_eq!(
        subkeys,
        Subkeys {
            names: vec!["S-1-5-18".to_owned()],
            whole: true
        }
    );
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
        error: "ERROR_KEY_DELETED".into(),
    })
    .disclose("HKU", "the caller's consequence");

    assert_eq!(
        subkeys,
        Subkeys {
            names: vec!["S-1-5-18".to_owned()],
            whole: false
        }
    );
    let out = log.snapshot();
    assert!(
        out.contains("WARN"),
        "a pass that stopped early warns where an uninstall's reader sees it: {out}"
    );
    for wanted in [
        "ERROR_KEY_DELETED",
        "index=1",
        "key=\"HKU\"",
        "the caller's consequence",
    ] {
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
            error: "ERROR_KEY_DELETED".into(),
        })
    }
    .disclose("HKU", "the caller's consequence");

    assert!(!subkeys.whole);
    let out = log.snapshot();
    for wanted in ["ERROR_KEY_DELETED", "no watch"] {
        assert!(out.contains(wanted), "a warning carries {wanted}: {out}");
    }
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn the_enum_status_constants_are_the_win32_ones() {
    // The classification above is spelled in numbers so it compiles off
    // Windows. This is what keeps those numbers honest.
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

    assert!(subkeys.whole);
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
    let (scratch, _key) = scratch_with_children("unwatched");
    let key = windows_registry::CURRENT_USER
        .options()
        .access(KEY_ENUMERATE_SUB_KEYS.0)
        .open(scratch.path())
        .expect("open to list only");
    let (log, _g) = capture();

    let subkeys = subkey_names(&key).disclose("HKU", "the caller's consequence");

    assert_eq!(
        subkeys,
        Subkeys {
            names: ["a", "b", "c"].map(str::to_owned).to_vec(),
            whole: false
        }
    );
    let out = log.snapshot();
    for wanted in ["WARN", "key=\"HKU\"", "the caller's consequence"] {
        assert!(out.contains(wanted), "the warning carries {wanted}: {out}");
    }
}
