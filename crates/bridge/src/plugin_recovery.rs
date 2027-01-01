// The plugin reap.
//
// Reads `bridge-plugins.json` (written by `plugin_state`), kills every
// process it records, by exact cosca identity — `(pid, raw kernel start
// token)` compared exactly, so a recycled pid is never mistaken for the
// recorded process — and waits for them to exit: until then one can still
// change the folders it works in.
//
// One function, three callers: bridge startup (`boot::end_left_plugins`),
// session teardown (`Session::teardown`), and the test harness's
// teardown.
//
// The invariant this exists to hold: a record may be removed only by the
// component that accounted for it, and the file goes when none remain. Removing
// a record after a failed load would forget a plugin that is still running, and
// it holds a server connection and a local port forever. A record appended
// while the reap ran is not one it accounted for, so it stays.
//
// Best-effort — errors are logged, nothing unwinds. `Drop` in the test harness
// calls this, and a panic there while a test is already unwinding would abort
// the whole test binary.

use crate::exit_limit::EXIT_LIMIT;
use crate::plugin_state::{self, PluginState};
use cosca::identity::{ProcessId, Resolved};
use hole_common::identity_record::RecordVerdict;
use std::path::Path;
use std::time::{Duration, Instant};
use util::versioned_file::Loaded;

/// Kill every plugin process recorded under `state_dir`, wait for them to exit,
/// at most [`EXIT_LIMIT`] for all of them, then remove the records that were
/// accounted for.
pub fn reap_recorded_plugins(state_dir: &Path) {
    reap_loaded(plugin_state::load(state_dir), state_dir, EXIT_LIMIT);
}

/// [`reap_recorded_plugins`] on a blocking thread, so an async caller does not hold a runtime worker. A panic in the
/// reap is logged, not propagated; a blocking task the runtime cancelled never ran, so the reap runs here instead.
pub async fn reap_recorded_plugins_blocking(state_dir: &Path) {
    let owned = state_dir.to_path_buf();
    let joined = tokio::task::spawn_blocking(move || reap_recorded_plugins(&owned)).await;
    settle_blocking_reap(joined, state_dir);
}

/// What follows the join of the blocking reap: a panic is logged as one, and a cancelled task, which never ran, is
/// replaced by an inline reap, because the reap must happen.
fn settle_blocking_reap(joined: Result<(), tokio::task::JoinError>, state_dir: &Path) {
    let Err(e) = joined else { return };
    if e.is_panic() {
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            "reap_recorded_plugins task panicked"
        );
        return;
    }
    tracing::warn!(
        error = &e as &dyn std::error::Error,
        "reap_recorded_plugins task was cancelled before it ran; reaping inline"
    );
    reap_recorded_plugins(state_dir);
}

/// The reap's dispositions, over an already-loaded state. Taking `Loaded` by
/// value makes every arm drivable from a test without a fixture that has to
/// defeat a real `fs::read`.
pub(crate) fn reap_loaded(loaded: Loaded<PluginState>, state_dir: &Path, limit: Duration) {
    reap_loaded_with(
        loaded,
        state_dir,
        limit,
        |record| ProcessId::try_from(record),
        |id| {
            let Some(process) = cosca::Process::open(id)? else {
                return Ok(None);
            };
            process.kill()?;
            Ok(Some(process))
        },
        |process, left| process.wait_timeout(left),
    );
}

/// [`reap_loaded`] with the per-record steps injected: the restore, the kill
/// (`None`: no process has the identity any more, so it is gone) and the wait
/// for the killed process, `false` if it is still running once `limit` has
/// passed. Restore and kill fail only on states this host cannot be made to
/// produce — a restore refused by the host's own unreadable boot session, a
/// kill on a target cosca could not open or assess — so the accounting rule's
/// failure legs need these seams.
pub(crate) fn reap_loaded_with<K>(
    loaded: Loaded<PluginState>,
    state_dir: &Path,
    limit: Duration,
    restore: impl Fn(&cosca::identity::ProcessIdRecord) -> Result<ProcessId, cosca::error::Error>,
    kill: impl Fn(ProcessId) -> Result<Option<K>, cosca::error::Error>,
    wait: impl Fn(&K, Duration) -> Result<bool, cosca::error::Error>,
) {
    let state = match loaded {
        Loaded::Absent => return,
        Loaded::Unreadable { error, .. } => {
            tracing::error!(
                error = &*error as &dyn std::error::Error,
                file = plugin_state::STATE_FILE_NAME,
                "plugin state file could not be read; keeping it so the next start retries"
            );
            return;
        }
        // A newer or a corrupt record may name live plugins nobody here can interpret: forgetting it would leak them
        // untraceably.
        Loaded::Newer { .. } => {
            tracing::error!(
                file = plugin_state::STATE_FILE_NAME,
                "plugin state file is from a newer release; keeping it, its plugins cannot be accounted for"
            );
            return;
        }
        Loaded::Corrupt { .. } => {
            tracing::error!(
                file = plugin_state::STATE_FILE_NAME,
                "plugin state file is corrupt; keeping it, its plugins cannot be accounted for"
            );
            return;
        }
        Loaded::Obsolete { .. } => {
            tracing::error!(
                file = plugin_state::STATE_FILE_NAME,
                "plugin state file is at an obsolete schema; discarding it and accepting a one-time orphan leak"
            );
            clear_obsolete_or_log(state_dir);
            return;
        }
        Loaded::Current { value, .. } => value,
    };

    // Kills and waits run outside the record's lock. A record is accounted for
    // once its process has exited, or is provably gone, or the record is
    // provably unrestorable on this host. All are killed before the first wait,
    // so one that takes long to exit leaves none of the others running.
    let mut accounted = Vec::new();
    let mut killed = Vec::new();
    let mut all_accounted = true;
    for record in &state.plugins {
        let id = match RecordVerdict::of(restore(record)) {
            RecordVerdict::Valid(id) => id,
            RecordVerdict::Refused(e) => {
                // Accounted: no attempt here restores the record, so keeping the file for it would litter forever.
                tracing::error!(
                    pid = record.pid,
                    error = &e as &dyn std::error::Error,
                    "recorded plugin identity is a record this build cannot read (an earlier release's format, another platform or boot, or an invalid pid); it is dropped without a kill"
                );
                accounted.push(record.clone());
                continue;
            }
            RecordVerdict::Transient(e) => {
                // Unaccounted: the refusal is about THIS HOST, not the record, so
                // the record may still name a live plugin holding a server
                // connection and a local port.
                all_accounted = false;
                tracing::warn!(
                    pid = record.pid,
                    error = &e as &dyn std::error::Error,
                    "recorded plugin identity could not be checked on this host; keeping the file so the next start retries"
                );
                continue;
            }
            RecordVerdict::Unrecognised(e) => {
                // Unaccounted: nothing says the record names nothing, so it may name a live plugin.
                all_accounted = false;
                tracing::warn!(
                    pid = record.pid,
                    error = &e as &dyn std::error::Error,
                    "recorded plugin identity failed to restore with an error this build does not classify; keeping the file"
                );
                continue;
            }
        };

        // Diagnostic only. `kill` answers `Ok` for a killed process, for a
        // recycled pid it spared, and for one already gone, so its return
        // value alone collapses three outcomes into one. A race between this
        // read and the kill can mislabel a log line and can never misroute a
        // kill — the kill is cosca's own identity-checked call.
        let observation = observe(id);
        match kill(id) {
            Ok(process) => killed.push((record, observation, process)),
            // Unaccounted: cosca fails a kill only for a target it could not
            // open or assess, i.e. exactly when it may still be running.
            Err(e) => {
                all_accounted = false;
                tracing::warn!(
                    pid = record.pid,
                    token = record.token,
                    observation,
                    error = &e as &dyn std::error::Error,
                    "failed to kill recorded plugin"
                );
            }
        }
    }

    let started = Instant::now();
    for (record, observation, process) in killed {
        let exited = match &process {
            Some(process) => wait(process, limit.saturating_sub(started.elapsed())),
            None => Ok(true),
        };
        match exited {
            Ok(true) => {
                tracing::info!(
                    pid = record.pid,
                    token = record.token,
                    observation,
                    "reaped recorded plugin"
                );
                accounted.push(record.clone());
            }
            Ok(false) => {
                all_accounted = false;
                tracing::warn!(
                    pid = record.pid,
                    token = record.token,
                    observation,
                    "killed recorded plugin had not exited when the time limit passed"
                );
            }
            Err(e) => {
                all_accounted = false;
                tracing::warn!(
                    pid = record.pid,
                    token = record.token,
                    observation,
                    error = &e as &dyn std::error::Error,
                    "could not wait for killed recorded plugin to exit"
                );
            }
        }
    }

    // A file it cannot read is named by `remove_accounted` itself.
    match plugin_state::remove_accounted(state_dir, &accounted) {
        Ok(_) => {}
        Err(e) => tracing::warn!(
            error = &e as &dyn std::error::Error,
            "failed to remove reaped records from the plugin state file"
        ),
    }
    if !all_accounted {
        tracing::warn!(
            file = plugin_state::STATE_FILE_NAME,
            "keeping the unaccounted records in the plugin state file for the next start"
        );
    }
}

/// A dropped `clear` failure leaves the file in place forever, which is the
/// same litter bug one layer down — so state the disposition at every call.
fn clear_obsolete_or_log(state_dir: &Path) {
    if let Err(e) = plugin_state::clear_obsolete(state_dir) {
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            "failed to clear plugin state file"
        );
    }
}

/// What the pid names right now, relative to the record.
fn observe(id: ProcessId) -> &'static str {
    match ProcessId::of(id.pid()) {
        Resolved::Found(live) if live == id => "match",
        Resolved::Found(_) => "recycled",
        Resolved::Gone => "gone",
        Resolved::Unknown => "unassessable",
    }
}

#[cfg(test)]
#[path = "plugin_recovery_tests.rs"]
mod plugin_recovery_tests;
