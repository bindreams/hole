//! The interactive import flow: pick a file, import it, report what
//! happened.
//!
//! All of it runs in this process, on purpose. File > Import lives in a
//! Rust-owned menu and the import itself is already Rust
//! ([`import_file`]), so routing the click through the webview
//! would mean handing a *command* to a document that may not be listening
//! yet — an exactly-once delivery problem, over a channel
//! ([`Emitter::emit`]) that reports success as soon as it dispatches. Doing
//! the work here leaves the frontend nothing to *do*: the bridge already
//! keeps the servers by the time [`EVENT_SERVERS_IMPORTED`] goes out. What a
//! dashboard that misses it skips is the summary toast and the auto-test of
//! the new entries.
//!
//! Failures are rendered here too ([`describe_failure`]) so they can be
//! shown whether or not a window is up, and so the wording has one home
//! instead of a Rust enum and a TypeScript mirror of it.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_dialog::DialogExt;
use tracing::{info, warn};

use crate::asked::{AskedChange, Asks, Change, Message};
use crate::commands::{import_file, ImportFailure};
use crate::settings_change;
use crate::state::AppState;

/// Emitted after any import attempt that changed something or failed. The
/// dashboard's matching `listen()` is in `ui/main.ts`; nothing ties the two
/// names together but the test in `import_dialog_tests.rs`.
pub const EVENT_SERVERS_IMPORTED: &str = "servers-imported";

// ImportFlow ==========================================================================================================

/// Keeps the interactive import flow to one at a time.
///
/// Two policies, because the two things being guarded want different
/// answers to "someone else is busy":
///
/// * The **picker** *refuses*. Clicking Import while the file dialog is
///   already up should do nothing — queueing a second dialog behind the
///   first is never what the user meant.
/// * The **error dialogs** *wait*. A drop that lands mid-import is a separate
///   request the user still wants honoured, but its per-file error dialogs
///   must not stack on top of the earlier one's.
#[derive(Default)]
pub struct ImportFlow {
    picker_open: AtomicBool,
    dialogs: Mutex<()>,
}

impl ImportFlow {
    /// Claim the right to open the picker, or `None` when one is already
    /// up. Dropping the returned [`PickerClaim`] releases it.
    pub fn claim_picker(self: &Arc<Self>) -> Option<PickerClaim> {
        self.picker_open
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        Some(PickerClaim(Arc::clone(self)))
    }
}

/// Holds the picker open for as long as it lives. Release is by `Drop`, so
/// every way out of the dialog — a chosen file, a cancel, an unwind —
/// frees it without a caller having to remember to.
pub struct PickerClaim(Arc<ImportFlow>);

impl Drop for PickerClaim {
    fn drop(&mut self) {
        self.0.picker_open.store(false, Ordering::Release);
    }
}

// Failure rendering ===================================================================================================

/// A failure as the user should read it.
pub struct FailureMessage {
    pub title: String,
    pub body: String,
}

/// Describe `failure` in plain language, for a reader who knows what a
/// Shadowsocks profile is but not necessarily what JSON is.
pub fn describe_failure(failure: &ImportFailure) -> FailureMessage {
    let (title, body) = match failure {
        ImportFailure::FileError { detail } => ("Could not import the file", detail.clone()),
        ImportFailure::CorruptedJson => (
            "Could not import the file",
            "This file is not valid JSON — it may be corrupted or in a wrong format.".to_string(),
        ),
        ImportFailure::UnrecognizedFormat { missing_field } => (
            "Could not import the file",
            format!(
                "This file was not recognized as a Shadowsocks configuration: \
                 the required field \"{missing_field}\" is missing."
            ),
        ),
        ImportFailure::UnsupportedPlugin { plugin, supported } => (
            "Plugin not supported",
            format!(
                "The profile uses plugin \"{plugin}\", which is not bundled with Hole. \
                 Hole bundles: {}.",
                supported.join(", ")
            ),
        ),
        ImportFailure::InvalidValue { detail } => (
            "Could not import the file",
            format!("Invalid value in the profile: {detail}."),
        ),
        ImportFailure::Change(failure) => ("Could not import the servers", failure.text()),
    };
    FailureMessage {
        title: title.to_string(),
        body,
    }
}

// Outcome =============================================================================================================

/// What an import attempt did, as the dashboard needs to hear it: the ids of the imported servers, to auto-test, and how
/// many files failed (each of which the user has already seen a dialog for).
#[derive(Debug, Clone, Serialize)]
pub struct ImportOutcome {
    pub appended: Vec<String>,
    pub failed: usize,
}

/// Show `message` and wait for the user to dismiss it. Blocking and
/// sequential on purpose: each failure is about one specific file, so they
/// should be acknowledged one at a time rather than collapse into a toast.
/// Must not be called on the main thread.
fn show_failure(app: &AppHandle, message: &FailureMessage) {
    app.dialog()
        .message(message.body.clone())
        .title(message.title.clone())
        .kind(tauri_plugin_dialog::MessageDialogKind::Error)
        .blocking_show();
}

/// A file that the person chose, and the change of the settings it asks for.
pub type AskedImport = (PathBuf, AskedChange);

/// Take this where the person asks, as [`Asks::ask_change`].
fn ask_imports(asks: &Asks, paths: Vec<PathBuf>) -> Vec<AskedImport> {
    paths
        .into_iter()
        .map(|path| (path, asks.ask_change(Change::Import, None)))
        .collect()
}

/// A file that was not imported.
#[derive(Debug)]
struct FailedImport {
    failure: ImportFailure,
    /// Held until the person has closed the dialog.
    told: Message,
}

/// Imports every file before the person is told of any: an Exit waits for the imports and not for a dialog. One that an
/// Exit took back is left out: what ends the Exit tells of it.
fn import_all(
    files: Vec<AskedImport>,
    import: impl Fn(&Path, &Arc<AskedChange>) -> Result<Vec<String>, ImportFailure>,
) -> Vec<Result<Vec<String>, FailedImport>> {
    let import_one = |(path, asked): AskedImport| {
        let asked = Arc::new(asked);
        let failure = match import(&path, &asked) {
            Ok(ids) => return Some(Ok(ids)),
            Err(failure) => failure,
        };
        let told = match &failure {
            ImportFailure::Change(failure) => failure.of_asked(&asked)?,
            ImportFailure::FileError { .. } => asked.failed(),
            ImportFailure::CorruptedJson => asked.failed(),
            ImportFailure::UnrecognizedFormat { .. } => asked.failed(),
            ImportFailure::UnsupportedPlugin { .. } => asked.failed(),
            ImportFailure::InvalidValue { .. } => asked.failed(),
        };
        Some(Err(FailedImport { failure, told }))
    };
    files.into_iter().filter_map(import_one).collect()
}

/// Fold per-file results into the outcome the dashboard hears, calling
/// `report` for each failure.
///
/// Split from [`report_failures`] so the accumulation — which decides what
/// the dashboard renders and auto-tests — is testable without an
/// `AppHandle`.
fn aggregate<E>(results: impl IntoIterator<Item = Result<Vec<String>, E>>, mut report: impl FnMut(E)) -> ImportOutcome {
    let mut appended = Vec::new();
    let mut failed = 0;
    for result in results {
        match result {
            Ok(mut ids) => appended.append(&mut ids),
            Err(failure) => {
                failed += 1;
                report(failure);
            }
        }
    }
    ImportOutcome { appended, failed }
}

/// Tells the person of each failure in `results`, one dialog after the other: `show` returns once they have closed it.
/// A second import queues behind the dialogs of this one instead of raising its own on top of them.
fn report_failures(
    flow: &ImportFlow,
    results: Vec<Result<Vec<String>, FailedImport>>,
    mut show: impl FnMut(&FailureMessage),
) -> ImportOutcome {
    // A poisoned lock only means a previous import panicked mid-dialog; the
    // guard protects sequencing, not data, so carry on.
    let _dialogs = flow.dialogs.lock().unwrap_or_else(|e| e.into_inner());
    aggregate(results, |failed| {
        show(&describe_failure(&failed.failure));
        drop(failed.told);
    })
}

// Entry points ========================================================================================================

/// Open the file picker and import what the user chooses. Returns as soon
/// as the dialog is up; the import runs off the main thread when it closes.
///
/// A click while a picker is already open is ignored — see [`ImportFlow`].
pub fn pick_and_import(app: &AppHandle) {
    let Some(claim) = app.state::<Arc<ImportFlow>>().claim_picker() else {
        info!("import: a file picker is already open; ignoring the repeat request");
        return;
    };
    let app = app.clone();
    app.dialog()
        .file()
        .set_title("Import Servers")
        .add_filter("JSON", &["json"])
        .pick_file({
            let app = app.clone();
            move |path| {
                let asks = app.state::<AppState>().link.asks().clone();
                // Held until the import finishes, so the next click can't
                // open a picker while this one's file is still being read.
                let _claim = claim;
                let Some(path) = path else {
                    info!("import: file picker cancelled");
                    return;
                };
                match path.into_path() {
                    Ok(path) => import_and_report(&app, ask_imports(&asks, vec![path])),
                    // Every other failure in this flow gets a dialog; this
                    // one must too, or the picker just closes and nothing
                    // visibly happens.
                    Err(e) => {
                        warn!(
                            error = &e as &dyn std::error::Error,
                            "import: picked file has no filesystem path"
                        );
                        show_failure(
                            &app,
                            &FailureMessage {
                                title: "Could not import the file".to_string(),
                                body: "Hole could not read the location the file picker returned.".to_string(),
                            },
                        );
                    }
                }
            }
        });
}

/// Import each of `files`, then report the failures. Blocks until the person has closed the last dialog, so callers on
/// the main thread or in an async task must offload it.
pub fn import_and_report(app: &AppHandle, files: Vec<AskedImport>) {
    if files.is_empty() {
        return;
    }
    let results = import_all(files, |path, asked| {
        let send = |servers| settings_change::change(app, asked, servers);
        tauri::async_runtime::block_on(import_file(path, send))
    });
    if results.is_empty() {
        return;
    }

    let flow = app.state::<Arc<ImportFlow>>();
    let outcome = report_failures(&flow, results, |message| show_failure(app, message));

    info!(
        appended = outcome.appended.len(),
        failed = outcome.failed,
        "import: finished"
    );
    // Best-effort: the bridge already keeps the servers, so a dashboard that
    // misses this skips only the summary and the tests.
    if let Err(e) = app.emit(EVENT_SERVERS_IMPORTED, &outcome) {
        warn!(
            error = &e as &dyn std::error::Error,
            "import: failed to announce the imported servers"
        );
    }
}

// Tauri commands ======================================================================================================

/// Open the import file picker. The dashboard's import zone calls this so
/// that clicking it and choosing File > Import are the same code path.
#[tauri::command]
pub fn import_from_dialog(app: AppHandle) {
    pick_and_import(&app);
}

/// Import files the user dropped onto the dashboard. Takes no
/// [`PickerClaim`], since no picker is involved — the paths come from the
/// drop — but its dialogs still queue behind any other import's via
/// [`ImportFlow`]'s `dialogs` lock, so it can block for as long as another
/// import's dialogs stay unanswered.
#[tauri::command]
pub fn import_dropped_files(app: AppHandle, paths: Vec<PathBuf>) {
    let files = ask_imports(app.state::<AppState>().link.asks(), paths);
    tauri::async_runtime::spawn(async move {
        // `blocking_show` inside must not run on the main thread, and this
        // can sit through several dialogs the user has to answer. The handle
        // is awaited rather than dropped so a panic is reported, not lost.
        let done = tauri::async_runtime::spawn_blocking(move || import_and_report(&app, files));
        if let Err(e) = done.await {
            warn!(
                error = &e as &dyn std::error::Error,
                "import: dropped-file import failed"
            );
        }
    });
}

#[cfg(test)]
#[path = "import_dialog_tests.rs"]
mod import_dialog_tests;
