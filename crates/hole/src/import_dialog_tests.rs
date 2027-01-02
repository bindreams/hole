use super::*;
use crate::asked::asked_tests::Task;
use crate::settings_change::ChangeFailure;
use std::sync::Arc;
use std::task::Poll;

// ImportFlow ==========================================================================================================

#[skuld::test]
fn picker_is_claimable_when_no_dialog_is_open() {
    let picker = Arc::new(ImportFlow::default());
    assert!(picker.claim_picker().is_some());
}

#[skuld::test]
fn picker_refuses_a_second_claim_while_one_is_held() {
    // Clicking Import again while the file picker is up must not stack a
    // second picker on top of it.
    let picker = Arc::new(ImportFlow::default());
    let _open = picker.claim_picker().expect("a free picker can be claimed");
    assert!(picker.claim_picker().is_none());
}

#[skuld::test]
fn picker_is_reclaimable_once_the_dialog_closes() {
    // Whatever ended the dialog — a file, a cancel, or a panic on the way
    // out — dropping the claim is what frees it, so no exit path can wedge
    // Import.
    let picker = Arc::new(ImportFlow::default());
    let open = picker.claim_picker().expect("a free picker can be claimed");
    drop(open);
    assert!(picker.claim_picker().is_some());
}

// report_failures =====================================================================================================

fn a_failed_import(asks: &Asks) -> Vec<Result<Vec<String>, FailedImport>> {
    let files = ask_imports(asks, vec!["a.json".into()]);
    import_all(files, |_, _| Err(ImportFailure::CorruptedJson))
}

/// The second import asks for its turn while a dialog of the first is open.
#[skuld::test]
fn the_dialogs_of_a_second_import_wait_for_those_of_the_first() {
    let (asks, flow) = (Asks::default(), ImportFlow::default());

    let first = report_failures(&flow, a_failed_import(&asks), |_| {
        assert!(
            flow.dialogs.try_lock().is_err(),
            "a second import shows a dialog on top"
        );
    });
    let mut shown = 0;
    let second = report_failures(&flow, a_failed_import(&asks), |_| shown += 1);

    assert_eq!((first.failed, second.failed, shown), (1, 1, 1));
}

#[skuld::test]
fn a_panic_in_a_dialog_does_not_keep_the_next_import_from_reporting() {
    let (asks, flow) = (Asks::default(), ImportFlow::default());
    let broken = a_failed_import(&asks);
    let first = std::panic::AssertUnwindSafe(|| report_failures(&flow, broken, |_| panic!("the dialog broke")));
    assert!(std::panic::catch_unwind(first).is_err());

    let mut shown = 0;
    report_failures(&flow, a_failed_import(&asks), |_| shown += 1);

    assert_eq!(shown, 1);
}

// describe_failure ====================================================================================================
//
// Rendering the failure where it happens is what lets the dialog be shown
// at all when no window is listening — and the `match` below is
// exhaustive, so a new `ImportFailure` variant is a compile error rather
// than a silent fallback string.

#[skuld::test]
fn corrupted_json_says_the_file_is_not_valid_json() {
    let m = describe_failure(&ImportFailure::CorruptedJson);
    assert!(m.title.to_lowercase().contains("import"), "{}", m.title);
    assert!(m.body.to_lowercase().contains("not valid json"), "{}", m.body);
}

#[skuld::test]
fn unrecognized_format_names_the_field_hole_looked_for() {
    let m = describe_failure(&ImportFailure::UnrecognizedFormat {
        missing_field: "server (or 'address')".into(),
    });
    assert!(m.title.to_lowercase().contains("import"), "{}", m.title);
    assert!(m.body.to_lowercase().contains("shadowsocks"), "{}", m.body);
    assert!(m.body.contains("server (or 'address')"), "{}", m.body);
}

#[skuld::test]
fn unsupported_plugin_names_the_plugin_and_what_is_bundled() {
    let m = describe_failure(&ImportFailure::UnsupportedPlugin {
        plugin: "kcptun".into(),
        supported: vec!["v2ray-plugin".into(), "galoshes".into()],
    });
    assert!(m.title.to_lowercase().contains("plugin"), "{}", m.title);
    assert!(m.body.contains("kcptun"), "{}", m.body);
    assert!(m.body.contains("v2ray-plugin"), "{}", m.body);
    assert!(m.body.contains("galoshes"), "{}", m.body);
}

#[skuld::test]
fn file_error_surfaces_the_prescrubbed_detail() {
    let m = describe_failure(&ImportFailure::FileError {
        detail: "file not found or not accessible".into(),
    });
    assert!(m.body.contains("file not found or not accessible"), "{}", m.body);
}

#[skuld::test]
fn invalid_value_surfaces_the_detail() {
    let m = describe_failure(&ImportFailure::InvalidValue {
        detail: "server_port 99999 out of range".into(),
    });
    assert!(m.title.to_lowercase().contains("import"), "{}", m.title);
    assert!(m.body.contains("99999"), "{}", m.body);
}

#[skuld::test]
fn an_import_the_settings_did_not_take_says_why() {
    let m = describe_failure(&ImportFailure::Change(ChangeFailure::Rejected("the reason".into())));
    assert!(m.title.to_lowercase().contains("import"), "{}", m.title);
    assert!(m.body.contains("the reason"), "{}", m.body);
}

#[skuld::test]
fn a_described_failure_carries_no_path_or_file_content() {
    // The body is what the user sees, and what lands in a screenshot or a
    // support thread. Only pre-scrubbed `detail` fields reach it; the
    // variants that could have carried the file's path or its contents
    // carry neither, so there is nothing for the wording to leak.
    for failure in [
        ImportFailure::CorruptedJson,
        ImportFailure::Change(ChangeFailure::NotReached),
        ImportFailure::UnrecognizedFormat {
            missing_field: "server".into(),
        },
    ] {
        let m = describe_failure(&failure);
        assert!(!m.body.contains('/'), "a path separator reached the dialog: {}", m.body);
        assert!(
            !m.body.to_lowercase().contains("secret") && !m.body.contains("password"),
            "{}",
            m.body
        );
    }
}

// aggregate ===========================================================================================================

#[skuld::test]
fn aggregate_accumulates_servers_across_files() {
    // Two files, both fine: every server from both must reach the outcome,
    // not just the last file's.
    let outcome = aggregate(
        [Ok(vec!["a".to_owned()]), Ok(vec!["b".to_owned(), "c".to_owned()])],
        |_: ImportFailure| panic!("no failures expected"),
    );
    assert_eq!(outcome.appended, ["a", "b", "c"]);
    assert_eq!(outcome.failed, 0);
}

#[skuld::test]
fn aggregate_counts_every_failure_and_keeps_the_successes() {
    // A failing file must not cost the servers imported either side of it.
    let mut reported = Vec::new();
    let outcome = aggregate(
        [
            Ok(vec!["a".to_owned()]),
            Err(ImportFailure::CorruptedJson),
            Ok(vec!["b".to_owned()]),
            Err(ImportFailure::Change(ChangeFailure::NotReached)),
        ],
        |failure| reported.push(format!("{failure:?}")),
    );
    assert_eq!(outcome.appended, ["a", "b"]);
    assert_eq!(outcome.failed, 2);
    assert_eq!(reported.len(), 2, "each failure is reported once");
}

#[skuld::test]
fn aggregate_of_nothing_is_empty() {
    let outcome = aggregate(Vec::new(), |_: ImportFailure| panic!("no failures expected"));
    assert!(outcome.appended.is_empty());
    assert_eq!(outcome.failed, 0);
}

// import_all ==========================================================================================================

fn two_files() -> Vec<PathBuf> {
    vec!["first.json".into(), "second.json".into()]
}

/// A dialog may stay open for hours, and the file after it must not wait for that.
#[skuld::test]
fn an_exit_waits_for_every_file_and_for_no_dialog() {
    let asks = Asks::default();
    let files = ask_imports(&asks, two_files());
    asks.begin_exit(|| {}).unwrap();
    let mut exit = Task::spawn(async { asks.exit_ended(async || true, || "given up", || "goes").await.0 });
    let exit = std::cell::RefCell::new(&mut exit);

    let results = import_all(files, |path, asked| {
        assert!(exit.borrow_mut().poll().is_pending(), "before {path:?} is imported");
        assert!(!asked.is_withdrawn(), "{path:?}");
        Ok(vec![path.display().to_string()])
    });

    assert!(results.iter().all(Result::is_ok), "{results:?}");
    assert_eq!(exit.borrow_mut().poll(), Poll::Ready("goes"));
}

/// Whatever the file fails of, the person is told, so the app stays.
#[skuld::test]
fn a_file_that_fails_ends_an_exit() {
    let failures = [
        ImportFailure::CorruptedJson,
        ImportFailure::Change(ChangeFailure::NotReached),
    ];
    for failure in failures {
        let asks = Asks::default();
        let files = ask_imports(&asks, two_files());
        asks.begin_exit(|| {}).unwrap();

        let results = import_all(files, |_, _| Err(failure.clone()));

        let told = results.iter().filter_map(|result| Some(&result.as_ref().err()?.told));
        assert_eq!(told.filter(|told| told.ends_exit()).count(), 2, "{failure:?}");
        let mut exit = Task::spawn(async { asks.exit_ended(async || true, || "given up", || "goes").await.0 });
        assert_eq!(
            exit.poll(),
            Poll::Ready("given up"),
            "{failure:?}, with both dialogs still open"
        );
    }
}

#[skuld::test]
fn a_file_that_an_exit_took_back_is_left_out() {
    let asks = Asks::default();
    let files = ask_imports(&asks, two_files());

    let results = import_all(files, |_, _| Err(ImportFailure::Change(ChangeFailure::TakenBack)));

    assert!(results.is_empty(), "{results:?}");
    let mut ended = Task::spawn(asks.ended());
    assert!(ended.poll().is_ready());
}

// ImportOutcome =======================================================================================================

#[skuld::test]
fn outcome_serializes_to_the_shape_the_dashboard_reads() {
    let json = serde_json::to_value(ImportOutcome {
        appended: vec!["a".to_owned()],
        failed: 2,
    })
    .expect("outcome serializes");
    assert_eq!(json["appended"], serde_json::json!(["a"]));
    assert_eq!(json["failed"], 2);
}

#[skuld::test]
fn servers_imported_event_name_matches_the_frontend() {
    // The emit and the `listen()` sit on opposite sides of the IPC boundary
    // with no shared definition. Losing it costs only a stale list until the
    // next config load — but a rename would still silently stop the
    // dashboard refreshing.
    let main_ts = include_str!("../../../ui/main.ts");
    assert!(
        main_ts.contains(&format!("\"{EVENT_SERVERS_IMPORTED}\"")),
        "ui/main.ts must listen for {EVENT_SERVERS_IMPORTED:?}"
    );
}
