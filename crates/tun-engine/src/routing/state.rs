//! Persisted route state for crash recovery.
//!
//! The caller (typically a bridge/VPN daemon) writes a small JSON file
//! before mutating the routing table, clears it after normal teardown, and
//! reads it on startup to clean up leaked routes from a previous crashed
//! run. Best-effort; not a multi-instance lock.
//!
//! The file is a [`VersionedFile`] of role [`Role::OsRecord`]: it is the only
//! evidence of what a run left in the routing table, so one this release
//! cannot read (a newer schema, or corrupt) or whose read fails with an I/O
//! error is never replaced, removed or acted on, and a connect is refused
//! over it.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use util::versioned_file::{
    Change, DefaultPlacement, Loaded, Obsolete, Role, Schema, StoreError, UpdateOutcome, VersionedFile, VersionedState,
    WhyUnreadable,
};

use super::{planned_routes, RouteId};

// Types ===============================================================================================================

/// The IPv4 server-bypass route's form when this record's own routes went
/// in — [`crate::gateway::NextHop`] at install time, persisted so a later
/// teardown (possibly a different process, after a crash) rebuilds the
/// matching delete command instead of guessing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RouteForm {
    /// The bypass names a gateway.
    Via,
    /// The bypass names only the interface — there was no gateway to name.
    OnLink,
}

/// Filename of the persisted state file under `state_dir`. Exported so
/// external tooling (notably `scripts/network-reset.py`) can reference the
/// single source of truth.
pub const STATE_FILE_NAME: &str = "bridge-routes.json";

/// Routes and interfaces the caller installed for the current proxy run.
/// Persisted to `<state_dir>/bridge-routes.json` while active, cleared on
/// clean shutdown. On next startup, recovery reads this file to clean up
/// any routes leaked by a previous crashed run.
///
/// Windows names each route's interface by its LUID (`tun_luid`, `interface_luid`): a LUID outlives a rename of the
/// adapter, where an alias does not. Both are zero on macOS, which has no LUID; its deletes name no interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteState {
    pub tun_name: String,
    /// The TUN adapter's LUID: the split routes' interface.
    pub tun_luid: u64,
    pub server_ip: IpAddr,
    pub interface_name: String,
    /// The upstream interface's LUID: the server bypass's interface.
    pub interface_luid: u64,
    /// The gateway `install` bypassed the tunnel through when this record's
    /// own routes went in; the unspecified address for an on-link bypass.
    pub original_gateway: IpAddr,
    /// The form `original_gateway`'s bypass route was installed in — see
    /// [`RouteForm`].
    pub route_form: RouteForm,
    /// The routes that run got into the table. Recovery deletes these and
    /// nothing else — see [`RouteId`] for the delete-side selectivity this
    /// provides on top of.
    pub installed: Vec<RouteId>,
    /// Route groups an earlier `install` in this same process retained
    /// because their own teardown could not confirm the routes gone —
    /// carried forward so a later `install`'s checkpoints layer on top
    /// instead of silently overwriting the only record of that leak. Each
    /// entry keeps its own provenance because it may belong to a different
    /// `tun_name`/`server_ip`/gateway than the record's own fields above.
    pub stale: Vec<StaleRecord>,
}

/// One retained-but-unswept group from a prior `install`/session — same
/// shape as [`RouteState`]'s own identity + `installed` fields, kept
/// separate because a `RouteState` can carry more than one such group
/// (a sweep can itself fail to fully drain).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaleRecord {
    pub tun_name: String,
    pub tun_luid: u64,
    pub server_ip: IpAddr,
    pub interface_name: String,
    pub interface_luid: u64,
    pub original_gateway: IpAddr,
    pub route_form: RouteForm,
    pub installed: Vec<RouteId>,
}

/// Schema 5, the current one. Schema 4 and below named the interfaces by alias only, so their records are dropped
/// (`Obsolete`): the routes they name are left as they are.
impl Schema for RouteState {
    const VERSION: u32 = 5;
    type Prev = Obsolete<4>;

    fn upgrade(prev: Obsolete<4>) -> Self {
        match prev {}
    }
}

impl VersionedState for RouteState {
    const FILE_NAME: &'static str = STATE_FILE_NAME;
    const ROLE: Role = Role::OsRecord;
}

util::assert_contiguous!(RouteState);

// Canonical form ======================================================================================================

/// Reduce a list of route-provenance groups to canonical form:
///
/// - groups sharing an identity (every field but `installed`) merge into one
///   whose `installed` is the union. The identity holds what determines the
///   deletes a group emits: the TUN's and the uplink's LUIDs on Windows, the
///   server, the gateway and the bypass form;
/// - each surviving group's `installed` is sanitized against
///   `planned_routes(server_ip)`, since an id with no possible teardown command
///   can never drain and would pin the group non-empty forever;
/// - a group left with an empty `installed` is dropped.
///
/// Two groups with the same identity would otherwise emit identical
/// deletes: the second is either never confirmed (permanently stuck
/// bookkeeping) or, on macOS's unscoped split-route deletes, removes whatever a
/// third party claimed after the first delete freed the prefix. The sole shared
/// entry point for every path that folds a group into a persisted
/// `stale`/`installed` set, sweep and crash recovery alike.
pub fn coalesce(groups: Vec<StaleRecord>) -> Vec<StaleRecord> {
    let mut merged: Vec<StaleRecord> = Vec::new();
    for g in groups {
        match merged.iter_mut().find(|m| {
            m.tun_name == g.tun_name
                && m.tun_luid == g.tun_luid
                && m.server_ip == g.server_ip
                && m.interface_name == g.interface_name
                && m.interface_luid == g.interface_luid
                && m.original_gateway == g.original_gateway
                && m.route_form == g.route_form
        }) {
            Some(existing) => {
                for id in g.installed {
                    if !existing.installed.contains(&id) {
                        existing.installed.push(id);
                    }
                }
            }
            None => merged.push(g),
        }
    }

    for g in &mut merged {
        let plannable = planned_routes(g.server_ip);
        let before = g.installed.len();
        g.installed.retain(|id| plannable.contains(id));
        if g.installed.len() != before {
            tracing::warn!(
                tun = %g.tun_name,
                server_ip = %g.server_ip,
                "route-provenance group names a route with no possible teardown command — dropping it"
            );
        }
    }

    merged.retain(|g| !g.installed.is_empty());
    merged
}

// I/O =================================================================================================================

/// The route record's file. Every read and write of it goes through this type.
pub type RouteFile = VersionedFile<RouteState>;

pub fn file(state_dir: &Path) -> RouteFile {
    VersionedFile::new(state_dir)
}

/// What a caller that acts on route records finds in the file.
#[derive(Debug)]
pub(crate) enum Found {
    /// A record to act on, migrated to the current schema if it was older.
    Records(RouteState),
    /// No record to act on.
    Nothing,
    /// A record this release cannot act on: newer, corrupt, or unread. It may
    /// name a leak nobody here can interpret, so nothing runs against it and
    /// nothing replaces it.
    Unreadable { path: PathBuf, cause: WhyUnreadable },
}

/// Reads the record and classifies it, for every site that acts on it.
pub(crate) fn read(file: &RouteFile) -> Found {
    match file.observe().loaded.into_actionable() {
        Ok(Some(record)) => Found::Records(record),
        Ok(None) => Found::Nothing,
        Err(cause) => Found::Unreadable {
            path: file.path().to_path_buf(),
            cause,
        },
    }
}

/// The raw load of the route record, for callers that need the [`Loaded`] variant.
pub fn load(state_dir: &Path) -> Loaded<RouteState> {
    file(state_dir).observe().loaded
}

/// The record's path, iff the connect gate must refuse to start over it: it
/// is newer, corrupt, or its read fails. `None` for a readable record and no
/// record.
pub fn blocking(state_dir: &Path) -> Option<PathBuf> {
    match read(&file(state_dir)) {
        Found::Unreadable { path, cause } => {
            assert!(
                RouteState::ROLE.blocks_connect(cause),
                "the route record is an OS record: every unreadable one blocks a connect ({cause})"
            );
            Some(path)
        }
        Found::Records(_) => None,
        Found::Nothing => None,
    }
}

/// Writes `state` atomically (same-directory temp file, `sync_all`, rename),
/// creating the directory if missing. A record this release cannot read, or
/// whose read fails with an I/O error, is refused, never overwritten. An older
/// record is replaced.
pub fn write(file: &RouteFile, state: &RouteState, owner: Option<(u32, u32)>) -> Result<(), StoreError> {
    file.update(&DefaultPlacement { owner }, |_| (Change::Store(state.clone()), ()))
        .map(|_| ())
}

/// What [`remove`] left of the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cleared {
    /// No record remains: deleted, or there was none.
    Gone,
    /// A record this release cannot read, or whose read fails, is still there:
    /// it is not this process's to remove.
    Kept,
}

/// Deletes the record. `Err` only on an I/O error.
pub fn remove(file: &RouteFile) -> Result<Cleared, StoreError> {
    let ((), outcome) = file.update(&DefaultPlacement::default(), |_| (Change::Remove, ()))?;
    match outcome {
        UpdateOutcome::Removed | UpdateOutcome::Absent => Ok(Cleared::Gone),
        UpdateOutcome::Kept => Ok(Cleared::Kept),
        // `Role::OsRecord` removes or keeps, never moves aside, and a `Remove` neither stores nor leaves unchanged.
        UpdateOutcome::MovedAside(_) | UpdateOutcome::Stored | UpdateOutcome::Unchanged => {
            unreachable!("removing an OS record answered {outcome:?}")
        }
    }
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod state_tests;
