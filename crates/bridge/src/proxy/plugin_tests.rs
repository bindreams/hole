// `CancellationToken::new` is the cancel-test harness root; module-level
// allow per clippy.toml's "Bridge cancellation contract" sanctioned-
// test-file exception.
#![allow(clippy::disallowed_methods)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use super::{proxy_err_to_io_err, ready_or_end, runtime_dir_env, start_plugin_chain, AdmittedPlugin, ChainTask};
use crate::proxy::config::BundledPlugin;
use crate::proxy::ProxyError;

/// An absolute path that exists nowhere: a fresh temp dir, never created files.
fn absent_plugin() -> BundledPlugin {
    let dir = tempfile::tempdir().unwrap();
    BundledPlugin::for_test("v2ray-plugin", dir.path().join("absent-binary"))
}

#[skuld::test]
async fn start_with_nonexistent_binary_returns_plugin_error() {
    let cancel = CancellationToken::new();
    let result = start_plugin_chain(
        &AdmittedPlugin::new(absent_plugin(), None).unwrap_or_else(|e| panic!("no options to refuse: {e}")),
        "127.0.0.1",
        12345,
        None,
        None,
        false,
        &cancel,
        None,
    )
    .await;

    let err = result.unwrap_err();
    assert!(
        matches!(err, ProxyError::Plugin(_)),
        "expected ProxyError::Plugin, got: {err:?}"
    );
}

/// `bind_ephemeral` refuses an empty protocol set outright, so that refusal
/// shows the chain sized the handoff port by the descriptor's `alloc_protocols`
/// rather than by a constant of its own.
#[skuld::test]
async fn start_sizes_the_handoff_port_by_the_descriptors_protocols() {
    static NO_PROTOCOLS: hole_common::plugin::PluginDescriptor = hole_common::plugin::PluginDescriptor {
        name: "no-protocols",
        binary_name: "no-protocols",
        user_visible: false,
        alloc_protocols: util::port_alloc::Protocols::empty(),
        takes_hole_directives: false,
        half_close: hole_common::plugin::HalfClose::Lost,
    };
    let dir = tempfile::tempdir().unwrap();
    let plugin = BundledPlugin::for_test_descriptor(&NO_PROTOCOLS, dir.path().join("absent-binary"));
    let cancel = CancellationToken::new();

    let admitted = AdmittedPlugin::new(plugin, None).unwrap_or_else(|e| panic!("no options to refuse: {e}"));

    let err = start_plugin_chain(&admitted, "127.0.0.1", 12345, None, None, false, &cancel, None)
        .await
        .unwrap_err();

    assert!(
        matches!(&err, ProxyError::Plugin(m) if m.contains("non-empty Protocols set")),
        "got: {err:?}"
    );
}

// Bind-race classification ============================================================================================
//
// The load-bearing guarantee: a plugin-reported `StartError::BindConflict`
// (mapped to `ProxyError::BindRace` in `spawn_plugin_runner_at`) must be
// retryable on EVERY OS. `proxy_err_to_io_err` synthesizes an
// `AddrInUse`-kind `io::Error` directly (NOT via `from_raw_os_error`,
// which is platform-fragile), and `bind_ephemeral` retries when
// `util::retry::is_bind_race` returns true. These tests pin both
// halves: BindRace IS a bind race; Plugin / Cancelled are NOT.

fn dummy_addr() -> SocketAddr {
    "127.0.0.1:5300".parse().unwrap()
}

#[skuld::test]
fn bind_race_maps_to_retryable_addr_in_use_io_error() {
    // errno 0 (unknown) is the worst case — even with no host-native errno
    // the synthesized ErrorKind must still classify as a bind race.
    let io_err = proxy_err_to_io_err(ProxyError::BindRace {
        errno: 0,
        addr: dummy_addr(),
    });
    assert_eq!(
        io_err.kind(),
        std::io::ErrorKind::AddrInUse,
        "BindRace must synthesize an AddrInUse-kind io::Error"
    );
    assert!(
        util::retry::is_bind_race(&io_err),
        "BindRace io::Error must classify as a retryable bind race on every OS"
    );
}

#[skuld::test]
fn bind_race_with_nonzero_errno_still_retryable() {
    // A host-native errno (e.g. macOS 48, Windows 10048, Linux 98) must
    // not change the classification — it keys on ErrorKind, not errno.
    let io_err = proxy_err_to_io_err(ProxyError::BindRace {
        errno: 10048,
        addr: dummy_addr(),
    });
    assert!(util::retry::is_bind_race(&io_err));
    // The errno is preserved in the message for bridge.log diagnostics.
    assert!(
        io_err.to_string().contains("10048"),
        "errno should be preserved in the io::Error message, got: {io_err}"
    );
}

#[skuld::test]
fn plugin_error_is_not_a_bind_race() {
    let io_err = proxy_err_to_io_err(ProxyError::Plugin("upstream dial failed".into()));
    assert!(
        !util::retry::is_bind_race(&io_err),
        "ProxyError::Plugin must NOT classify as a bind race (terminal failure)"
    );
}

#[skuld::test]
fn cancelled_is_not_a_bind_race() {
    let io_err = proxy_err_to_io_err(ProxyError::Cancelled);
    assert!(
        !util::retry::is_bind_race(&io_err),
        "ProxyError::Cancelled must NOT classify as a bind race"
    );
}

// ChainTask ownership =================================================================================================

/// Dropping a `ChainTask` signals shutdown and aborts the task, with no clock:
/// the token is read back, and a current-thread runtime processes the abort
/// before the test task resumes from one `yield_now`.
///
/// This is the cause the `tests/plugin_chain.rs` Drop tests guard end to end;
/// those go red only by taking long (a leaked chain ends on garter's own
/// bounds), this one fails by assertion.
#[skuld::test]
async fn dropping_a_chain_task_cancels_its_token_and_aborts_its_task() {
    let cancel = CancellationToken::new();
    let handle = tokio::spawn(std::future::pending::<garter::Result<()>>());
    let abort = handle.abort_handle();
    let task = ChainTask {
        handle,
        cancel: cancel.clone(),
    };
    assert!(!cancel.is_cancelled(), "the token starts unsignalled");
    assert!(!abort.is_finished(), "the task starts running");

    drop(task);
    tokio::task::yield_now().await;

    assert!(cancel.is_cancelled(), "Drop must signal the chain's shutdown token");
    assert!(abort.is_finished(), "Drop must abort the chain's task");
}

/// Sets its flag when dropped, so a task that owns it reports the moment its future is gone.
struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// garter's default drain for a plugin that is told to stop.
const PLUGINS_GRACE: Duration = Duration::from_secs(12);

/// A chain task that, once `cancel` fires, takes [`PLUGINS_GRACE`] to stop, as garter's runner does while it drains
/// its plugins. `gone` is set when the task's future is dropped: by an abort, or by running to its end.
fn draining_task(cancel: &CancellationToken, gone: &Arc<AtomicBool>) -> tokio::task::JoinHandle<garter::Result<()>> {
    let cancel = cancel.clone();
    let flag = DropFlag(Arc::clone(gone));
    tokio::spawn(async move {
        let _flag = flag;
        cancel.cancelled().await;
        tokio::time::sleep(PLUGINS_GRACE).await;
        Ok(())
    })
}

#[skuld::test]
async fn ending_a_plugin_chain_returns_only_once_its_task_is_gone() {
    // Paused: the plugins' grace elapses only if `end` awaits it.
    tokio::time::pause();
    let before = tokio::time::Instant::now();
    let cancel = CancellationToken::new();
    let gone = Arc::new(AtomicBool::new(false));
    let chain = super::PluginChain::over_task_for_test(draining_task(&cancel, &gone), cancel.clone(), absent_plugin());

    chain.end().await;

    assert!(
        gone.load(Ordering::SeqCst),
        "the task's future is gone when `end` returns"
    );
    assert!(cancel.is_cancelled(), "`end` signals the chain's shutdown token");
    assert_eq!(
        before.elapsed(),
        Duration::ZERO,
        "`end` does not wait for the plugins' grace"
    );
}

// Readiness: every failure ends the chain first =======================================================================

type ReadySender = oneshot::Sender<Result<garter::ChainReady, garter::StartError>>;

/// Drive [`ready_or_end`] over a [`draining_task`]: `settle` decides how readiness comes out, and returns the sender
/// when the channel must stay open. Returns the result and whether the chain's task was gone by the time
/// `ready_or_end` returned.
async fn readiness_outcome(
    settle: impl FnOnce(ReadySender, &CancellationToken) -> Option<ReadySender>,
) -> (Result<(), ProxyError>, bool) {
    let chain_cancel = CancellationToken::new();
    let start_cancel = CancellationToken::new();
    let gone = Arc::new(AtomicBool::new(false));
    let task = ChainTask {
        handle: draining_task(&chain_cancel, &gone),
        cancel: chain_cancel,
    };
    let (tx, rx) = oneshot::channel();
    let _held_open = settle(tx, &start_cancel);

    let result = ready_or_end(task, rx, &start_cancel).await;
    let gone_at_return = gone.load(Ordering::SeqCst);
    match result {
        Ok((task, _)) => {
            task.end().await;
            (Ok(()), gone_at_return)
        }
        Err(e) => (Err(e), gone_at_return),
    }
}

fn ready() -> garter::ChainReady {
    garter::ChainReady {
        listen: dummy_addr(),
        transports: garter::Transports::TCP,
    }
}

#[skuld::test]
async fn a_cancelled_readiness_wait_returns_without_the_plugins_grace() {
    // Paused: the grace elapses only if something awaits it.
    tokio::time::pause();
    let before = tokio::time::Instant::now();

    // Held open: the cancel is the only thing that can resolve the wait.
    let (result, gone) = readiness_outcome(|tx, start_cancel| {
        start_cancel.cancel();
        Some(tx)
    })
    .await;

    assert!(matches!(result, Err(ProxyError::Cancelled)));
    assert_eq!(
        before.elapsed(),
        Duration::ZERO,
        "a cancelled start must not wait for the plugin's own graceful stop"
    );
    assert!(gone, "the chain's task is gone when the cancel returns");
}

#[skuld::test]
async fn a_chain_that_reports_ready_is_left_running() {
    let (result, gone) = readiness_outcome(|tx, _| {
        let _ = tx.send(Ok(ready()));
        None
    })
    .await;

    assert!(result.is_ok());
    assert!(!gone, "a ready chain is handed back running");
}

#[skuld::test]
async fn every_failed_readiness_has_ended_the_chain_before_it_is_reported() {
    // Paused so the readiness timeout row elapses by the runtime's own auto-advance.
    tokio::time::pause();
    type Settle = Box<dyn FnOnce(ReadySender, &CancellationToken) -> Option<ReadySender>>;
    type Row = (&'static str, Settle, fn(&ProxyError) -> bool);
    let rows: Vec<Row> = vec![
        (
            "fatal start error",
            Box::new(|tx, _| {
                let _ = tx.send(Err(garter::StartError::Fatal {
                    detail: "boom".into(),
                    errno: None,
                }));
                None
            }),
            |e| matches!(e, ProxyError::Plugin(m) if m.contains("boom")),
        ),
        (
            "bind conflict",
            Box::new(|tx, _| {
                let _ = tx.send(Err(garter::StartError::BindConflict {
                    errno: 98,
                    addr: dummy_addr(),
                }));
                None
            }),
            |e| matches!(e, ProxyError::BindRace { .. }),
        ),
        (
            "plugin exited before ready",
            Box::new(|_, _| None),
            |e| matches!(e, ProxyError::Plugin(m) if m.contains("exited before becoming ready")),
        ),
        (
            "start cancelled",
            // Held open: the cancel is the only thing that can resolve the wait.
            Box::new(|tx, start_cancel| {
                start_cancel.cancel();
                Some(tx)
            }),
            |e| matches!(e, ProxyError::Cancelled),
        ),
        (
            "readiness timeout",
            // Held open and never cancelled: only the timeout can resolve the wait.
            Box::new(|tx, _| Some(tx)),
            |e| matches!(e, ProxyError::Plugin(m) if m.contains("did not become ready")),
        ),
    ];

    for (name, settle, expected) in rows {
        let (result, gone) = readiness_outcome(settle).await;
        let err = result.expect_err(name);
        assert!(expected(&err), "{name}: unexpected error {err:?}");
        assert!(gone, "{name}: the chain must have ended before the failure is reported");
    }
}

// Plugin identity: spawn-time record ==================================================================================

mod identity {
    use super::super::record_plugin_pid;
    use crate::plugin_state::{self, STATE_FILE_NAME};
    use crate::test_support::reap_child::EchoChild;
    use util::versioned_file::Loaded;

    #[skuld::test]
    fn pid_sink_appends_a_resolved_childs_record() {
        let dir = tempfile::tempdir().unwrap();
        let child = EchoChild::spawn();

        record_plugin_pid(dir.path(), child.pid(), None);

        let Loaded::Current { value: state, .. } = plugin_state::load(dir.path()) else {
            panic!("the sink must have written a loadable state file");
        };
        assert_eq!(state.plugins.len(), 1, "one spawn, one record");
        let restored = cosca::identity::ProcessId::try_from(&state.plugins[0]).expect("the record must restore");
        assert_eq!(
            restored,
            child.identity(),
            "the record must be built from the child's resolved identity"
        );
    }

    #[skuld::test]
    fn a_plugin_start_with_an_unreadable_record_still_succeeds() {
        // `record_plugin_pid` warns and returns; the record it could not extend is left as it was.
        let dir = tempfile::tempdir().unwrap();
        let corrupt = b"not json";
        std::fs::write(dir.path().join(STATE_FILE_NAME), corrupt).unwrap();

        record_plugin_pid(dir.path(), std::process::id(), None);

        assert_eq!(std::fs::read(dir.path().join(STATE_FILE_NAME)).unwrap(), corrupt);
    }

    #[skuld::test]
    fn pid_sink_appends_nothing_for_an_unresolvable_pid() {
        let dir = tempfile::tempdir().unwrap();

        record_plugin_pid(dir.path(), 999_999_999, None);

        assert!(
            !dir.path().join(STATE_FILE_NAME).exists(),
            "a pid that names nothing must not be recorded"
        );
    }
}

/// A failed append is the only trace a lost spawn record leaves. Without it a
/// plugin becomes unrecoverable on the next crash with nothing in the log.
#[skuld::test]
fn pid_sink_warns_when_the_append_fails() {
    use tracing_subscriber::layer::{Layer, SubscriberExt};

    let dir = tempfile::tempdir().unwrap();
    // A state dir whose parent path component is a file, so `create_dir_all`
    // cannot succeed and no write can land.
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, b"not a directory").unwrap();
    let state_dir = blocker.join("state");

    let writer = crate::test_support::log_capture::VecWriter::new();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
    );
    let pid = std::process::id();
    {
        let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
        super::record_plugin_pid(&state_dir, pid, None);
    }

    let output = writer.snapshot_string();
    assert!(
        output.contains(&pid.to_string()) && output.to_lowercase().contains("persist"),
        "a lost spawn record must name the pid and the failure; got:\n{output}"
    );
}

// A plugin's runtime directory ========================================================================================

/// A source of the given kind holding a stamped folder with `ex-ray` in it. The folder lives as long as the guard.
fn resolved_ex_ray(managed: bool) -> (tempfile::TempDir, BundledPlugin) {
    use crate::plugin_repair::PluginDirLayout;
    use crate::proxy::PluginSource;
    let tmp = tempfile::tempdir().unwrap();
    let folder = tmp.path().to_path_buf();
    std::fs::write(folder.join(format!("ex-ray{}", std::env::consts::EXE_SUFFIX)), b"fake").unwrap();
    std::fs::write(folder.join("layout.json"), r#"{"version": 1}"#).unwrap();
    let above = folder.parent().expect("the test's folder is in one");
    let layout = PluginDirLayout::new(folder.clone(), above.to_path_buf(), (0, 0)).expect("a folder in another");
    let source = match managed {
        true => PluginSource::Managed {
            layout,
            runtime_dir: folder.join("run"),
            verdict: {
                let verdict = crate::plugin_repair::RepairVerdict::default();
                verdict.record(crate::plugin_repair::Prepared::new(
                    crate::plugin_repair::RepairOutcome::Converged,
                    Ok(()),
                ));
                verdict
            },
        },
        false => PluginSource::Explicit { dir: folder },
    };
    let plugin = source.resolve("v2ray-plugin").unwrap();
    (tmp, plugin)
}

#[skuld::test]
fn a_managed_plugin_is_pointed_at_the_runtime_directory_through_xdg_runtime_dir() {
    let (_folder, plugin) = resolved_ex_ray(true);

    let (key, value) = runtime_dir_env(&plugin).expect("a managed plugin has a runtime directory");

    assert_eq!(key, "XDG_RUNTIME_DIR");
    assert_eq!(std::path::Path::new(&value), plugin.runtime_dir().unwrap());
}

#[skuld::test]
fn a_plugin_from_any_other_source_is_given_no_override() {
    let (_folder, plugin) = resolved_ex_ray(false);

    assert_eq!(runtime_dir_env(&plugin), None);
}
