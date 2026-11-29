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
        2,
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
        9,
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

    let pass = enumerate_subkeys(1, 4, |index, capacity| {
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

#[skuld::test]
fn a_pass_that_outgrows_its_sampled_count_is_not_cut_short() {
    // The `KeyIterator` shape that loses a first-time Entra-ID logon: it caps
    // the pass at the `cSubKeys` it sampled before starting, so a subkey added
    // mid-pass is never read at all. The count is a shortfall detector here,
    // never a bound.
    let pass = enumerate_subkeys(
        1,
        8,
        scripted(vec![
            EnumAnswer::Name("S-1-5-18".into()),
            EnumAnswer::Name("S-1-12-1-new".into()),
            EnumAnswer::End,
        ]),
    );

    assert_eq!(
        pass.names.len(),
        2,
        "the pass runs to end-of-list, not to the sampled count"
    );
    assert_eq!(pass.end, EnumEnd::Exhausted, "a list that grew lost nothing");
}

#[skuld::test]
fn a_pass_that_came_back_short_says_so() {
    // `RegEnumKeyExW` addresses subkeys by index: a subkey deleted mid-pass
    // shifts its successors down and carries one of them past the reader.
    // Nothing in the pass itself notices — the count taken before it does.
    let pass = enumerate_subkeys(
        3,
        8,
        scripted(vec![EnumAnswer::Name("S-1-5-18".into()), EnumAnswer::End]),
    );

    assert_eq!(pass.names, vec!["S-1-5-18".to_owned()]);
    assert_eq!(
        pass.end,
        EnumEnd::Shrank {
            yielded: 1,
            at_start: 3
        }
    );
}

// How a pass is disclosed ---------------------------------------------------------------------------------------------

#[skuld::test]
fn a_complete_pass_says_nothing() {
    let (log, _g) = capture();

    EnumEnd::Exhausted.disclose("HKU", "the caller's consequence");

    assert!(
        !log.snapshot().contains("WARN"),
        "a pass that lost nothing must not cry wolf: {}",
        log.snapshot()
    );
    assert!(!EnumEnd::Exhausted.lost_any());
}

#[skuld::test]
fn a_stopped_pass_warns_with_its_cause_and_the_callers_consequence() {
    let (log, _g) = capture();
    let end = EnumEnd::Stopped {
        index: 1,
        error: "ERROR_KEY_DELETED".into(),
    };

    end.disclose("HKU", "the caller's consequence");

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
    assert!(end.lost_any());
}

#[skuld::test]
fn a_short_pass_warns_with_both_counts() {
    let (log, _g) = capture();
    let end = EnumEnd::Shrank {
        yielded: 1,
        at_start: 3,
    };

    end.disclose("HKU", "the caller's consequence");

    let out = log.snapshot();
    assert!(
        out.contains("WARN"),
        "a pass that came back short must not be silent: {out}"
    );
    assert!(
        out.contains("at_start=3") && out.contains("yielded=1"),
        "the warning names both what the key held when the pass began and what came back: {out}"
    );
    assert!(out.contains("the caller's consequence"), "{out}");
    assert!(end.lost_any());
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

#[cfg(target_os = "windows")]
#[skuld::test]
fn the_real_pass_reads_the_loaded_hives() {
    // Every machine has the SYSTEM hive and `.DEFAULT` loaded.
    let pass = subkey_names(windows_registry::USERS).expect("size HKEY_USERS");

    assert_eq!(pass.end, EnumEnd::Exhausted);
    for wanted in [".DEFAULT", "S-1-5-18"] {
        assert!(
            pass.names.iter().any(|n| n == wanted),
            "{wanted} is among {:?}",
            pass.names
        );
    }
}
