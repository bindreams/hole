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

use super::split::HALVES;
use super::{RouteId, RouteRecovery};

// Types ===============================================================================================================

/// The IPv4 server-bypass route's form when this record's own routes went
/// in — [`crate::gateway::NextHop`] at install time, persisted so a later
/// teardown (possibly a different process, after a crash) rebuilds the
/// matching delete command instead of guessing.
///
/// A separate field from `original_gateway`, not folded into its `None`
/// case: "no gateway was ever recorded" (a schema 1/2/3 migration, which
/// predates on-link support entirely) and "the route WAS on-link" are
/// different facts. Collapsing them would make a migrated record — which
/// really did have a real gateway, just an unrecorded one — look on-link,
/// emitting the interface-scoped delete for a route that was actually
/// installed through a gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RouteForm {
    /// The bypass names a gateway.
    Via,
    /// The bypass names only the interface — there was no gateway to name.
    OnLink,
}

/// Whether the bridge that wrote a group had made its TUN descriptor
/// close-on-exec. A descriptor a child inherited keeps the TUN, and with it
/// every route through the TUN, alive after the bridge is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunDescriptor {
    /// A child spawned while the TUN was open may hold it. Every record
    /// migrated from schema 5 or older.
    MaybeInherited,
    /// No child spawned after the flag was set holds it. One spawned between
    /// the open and that call may.
    CloseOnExec,
}

impl TunDescriptor {
    /// What recovery does with a split route a group of this kind names.
    #[cfg(target_os = "windows")]
    pub fn split_recovery(self) -> RouteRecovery {
        match self {
            Self::MaybeInherited => RouteRecovery::Delete,
            Self::CloseOnExec => RouteRecovery::Delete,
        }
    }

    /// What recovery does with a split route a group of this kind names. A utun's routes leave inside its last
    /// close, and the last descriptor of a close-on-exec utun was the bridge's own.
    #[cfg(target_os = "macos")]
    pub fn split_recovery(self) -> RouteRecovery {
        match self {
            Self::MaybeInherited => RouteRecovery::Delete,
            Self::CloseOnExec => RouteRecovery::WentWithTun,
        }
    }
}

/// Filename of the persisted state file under `state_dir`. Exported so
/// external tooling (notably `scripts/network-reset.py`) can reference the
/// single source of truth.
pub const STATE_FILE_NAME: &str = "bridge-routes.json";

/// Routes and interfaces the caller installed for the current proxy run.
/// Persisted to `<state_dir>/bridge-routes.json` while active, cleared on
/// clean shutdown. On next startup, recovery reads this file to clean up
/// any routes leaked by a previous crashed run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteState {
    pub tun_name: String,
    pub server_ip: IpAddr,
    pub interface_name: String,
    /// The gateway `install` bypassed the tunnel through when this record's
    /// own routes went in. `None` only for a record migrated from schema 1
    /// or 2, which never persisted it — those deletes fall back to the old
    /// unscoped form (a disclosed residual). A fresh write always sets `Some`.
    pub original_gateway: Option<IpAddr>,
    /// The form `original_gateway`'s bypass route was installed in — see
    /// [`RouteForm`]. Migrated records default to [`RouteForm::Via`], same as
    /// `original_gateway` defaulting to `None`: on-link support postdates
    /// every schema this migrates from.
    pub route_form: RouteForm,
    /// Whether that run's TUN descriptor was close-on-exec.
    pub tun_descriptor: TunDescriptor,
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
    pub server_ip: IpAddr,
    pub interface_name: String,
    pub original_gateway: Option<IpAddr>,
    pub route_form: RouteForm,
    pub tun_descriptor: TunDescriptor,
    pub installed: Vec<RouteId>,
}

// Schema history ------------------------------------------------------------------------------------------------------
//
// Each version is its own frozen type, linked to the one before it. The file's
// framing carries the version, so no type below holds it.

/// A route of schemas 2 to 4, which named the four halves.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RouteIdV4 {
    SplitV4Low,
    SplitV4High,
    SplitV6Low,
    SplitV6High,
    ServerBypass,
}

impl From<RouteIdV4> for RouteId {
    fn from(old: RouteIdV4) -> Self {
        let [v4_low, v4_high, v6_low, v6_high] = HALVES;
        match old {
            RouteIdV4::SplitV4Low => Self::Split(v4_low),
            RouteIdV4::SplitV4High => Self::Split(v4_high),
            RouteIdV4::SplitV6Low => Self::Split(v6_low),
            RouteIdV4::SplitV6High => Self::Split(v6_high),
            RouteIdV4::ServerBypass => Self::ServerBypass,
        }
    }
}

/// The routes an install for `server_ip` attempted under schemas 1 to 4, in command order.
fn planned_routes_v4(server_ip: IpAddr) -> Vec<RouteIdV4> {
    let mut ids = Vec::new();
    if !server_ip.to_canonical().is_loopback() {
        ids.push(RouteIdV4::ServerBypass);
    }
    ids.extend([
        RouteIdV4::SplitV4Low,
        RouteIdV4::SplitV4High,
        RouteIdV4::SplitV6Low,
        RouteIdV4::SplitV6High,
    ]);
    ids
}

/// Schema 1: no `installed` field. Its teardown deleted every route an install
/// for `server_ip` would have created, whether or not that install succeeded.
#[derive(Debug, Deserialize)]
pub struct RouteStateV1 {
    tun_name: String,
    server_ip: IpAddr,
    interface_name: String,
}

impl Schema for RouteStateV1 {
    const VERSION: u32 = 1;
    type Prev = Obsolete<0>;

    fn upgrade(prev: Obsolete<0>) -> Self {
        match prev {}
    }
}

/// Schema 2: like [`RouteState`] but without `original_gateway`/`stale` — the
/// gateway a v2 record's own routes used was never persisted, and v2 had no
/// concept of carried-forward leftovers.
#[derive(Debug, Deserialize)]
pub struct RouteStateV2 {
    tun_name: String,
    server_ip: IpAddr,
    interface_name: String,
    installed: Vec<RouteIdV4>,
}

impl Schema for RouteStateV2 {
    const VERSION: u32 = 2;
    type Prev = RouteStateV1;

    /// Reproduce v1's delete set exactly. A v1 file is written by a bridge
    /// that has already crashed, so its leak is whatever that run planned;
    /// assuming the full set cleans up at least as much as the old code did.
    fn upgrade(prev: RouteStateV1) -> Self {
        Self {
            installed: planned_routes_v4(prev.server_ip),
            tun_name: prev.tun_name,
            server_ip: prev.server_ip,
            interface_name: prev.interface_name,
        }
    }
}

/// Schema 3: like [`RouteState`] but without `route_form` — a schema-3
/// record predates on-link support entirely, so every route it names was
/// installed through a real gateway.
#[derive(Debug, Deserialize)]
pub struct RouteStateV3 {
    tun_name: String,
    server_ip: IpAddr,
    interface_name: String,
    original_gateway: Option<IpAddr>,
    installed: Vec<RouteIdV4>,
    stale: Vec<StaleRecordV3>,
}

/// [`StaleRecordV4`] without `route_form`, matching [`RouteStateV3`]'s vintage.
#[derive(Debug, Deserialize)]
pub struct StaleRecordV3 {
    tun_name: String,
    server_ip: IpAddr,
    interface_name: String,
    original_gateway: Option<IpAddr>,
    installed: Vec<RouteIdV4>,
}

impl Schema for RouteStateV3 {
    const VERSION: u32 = 3;
    type Prev = RouteStateV2;

    /// The gateway v2 never persisted stays unknown, and there were no stale
    /// groups.
    fn upgrade(prev: RouteStateV2) -> Self {
        Self {
            tun_name: prev.tun_name,
            server_ip: prev.server_ip,
            interface_name: prev.interface_name,
            original_gateway: None,
            installed: prev.installed,
            stale: Vec::new(),
        }
    }
}

/// Schema 4: like [`RouteState`], but naming the four halves by [`RouteIdV4`].
#[derive(Debug, Deserialize)]
pub struct RouteStateV4 {
    tun_name: String,
    server_ip: IpAddr,
    interface_name: String,
    original_gateway: Option<IpAddr>,
    route_form: RouteForm,
    installed: Vec<RouteIdV4>,
    stale: Vec<StaleRecordV4>,
}

/// [`StaleRecord`] over [`RouteIdV4`], matching [`RouteStateV4`]'s vintage.
#[derive(Debug, Deserialize)]
pub struct StaleRecordV4 {
    tun_name: String,
    server_ip: IpAddr,
    interface_name: String,
    original_gateway: Option<IpAddr>,
    route_form: RouteForm,
    installed: Vec<RouteIdV4>,
}

impl From<StaleRecordV3> for StaleRecordV4 {
    fn from(old: StaleRecordV3) -> Self {
        Self {
            tun_name: old.tun_name,
            server_ip: old.server_ip,
            interface_name: old.interface_name,
            original_gateway: old.original_gateway,
            route_form: RouteForm::Via,
            installed: old.installed,
        }
    }
}

impl Schema for RouteStateV4 {
    const VERSION: u32 = 4;
    type Prev = RouteStateV3;

    /// No older schema had an on-link bypass, so every group takes the
    /// gateway form.
    fn upgrade(prev: RouteStateV3) -> Self {
        Self {
            tun_name: prev.tun_name,
            server_ip: prev.server_ip,
            interface_name: prev.interface_name,
            original_gateway: prev.original_gateway,
            route_form: RouteForm::Via,
            installed: prev.installed,
            stale: prev.stale.into_iter().map(StaleRecordV4::from).collect(),
        }
    }
}

/// Schema 5: like [`RouteState`] but without `tun_descriptor`.
#[derive(Debug, Deserialize)]
pub struct RouteStateV5 {
    tun_name: String,
    server_ip: IpAddr,
    interface_name: String,
    original_gateway: Option<IpAddr>,
    route_form: RouteForm,
    installed: Vec<RouteId>,
    stale: Vec<StaleRecordV5>,
}

/// [`StaleRecord`] without `tun_descriptor`, matching [`RouteStateV5`]'s vintage.
#[derive(Debug, Deserialize)]
pub struct StaleRecordV5 {
    tun_name: String,
    server_ip: IpAddr,
    interface_name: String,
    original_gateway: Option<IpAddr>,
    route_form: RouteForm,
    installed: Vec<RouteId>,
}

impl From<StaleRecordV4> for StaleRecordV5 {
    fn from(old: StaleRecordV4) -> Self {
        Self {
            tun_name: old.tun_name,
            server_ip: old.server_ip,
            interface_name: old.interface_name,
            original_gateway: old.original_gateway,
            route_form: old.route_form,
            installed: old.installed.into_iter().map(RouteId::from).collect(),
        }
    }
}

impl Schema for RouteStateV5 {
    const VERSION: u32 = 5;
    type Prev = RouteStateV4;

    /// Each half becomes the split of its own prefix.
    fn upgrade(prev: RouteStateV4) -> Self {
        Self {
            tun_name: prev.tun_name,
            server_ip: prev.server_ip,
            interface_name: prev.interface_name,
            original_gateway: prev.original_gateway,
            route_form: prev.route_form,
            installed: prev.installed.into_iter().map(RouteId::from).collect(),
            stale: prev.stale.into_iter().map(StaleRecordV5::from).collect(),
        }
    }
}

impl From<StaleRecordV5> for StaleRecord {
    fn from(old: StaleRecordV5) -> Self {
        Self {
            tun_name: old.tun_name,
            server_ip: old.server_ip,
            interface_name: old.interface_name,
            original_gateway: old.original_gateway,
            route_form: old.route_form,
            tun_descriptor: TunDescriptor::MaybeInherited,
            installed: old.installed,
        }
    }
}

/// Schema 6, the current one.
impl Schema for RouteState {
    const VERSION: u32 = 6;
    type Prev = RouteStateV5;

    /// No older release made its TUN descriptor close-on-exec, so the record
    /// and every group may have been inherited.
    fn upgrade(prev: RouteStateV5) -> Self {
        Self {
            tun_name: prev.tun_name,
            server_ip: prev.server_ip,
            interface_name: prev.interface_name,
            original_gateway: prev.original_gateway,
            route_form: prev.route_form,
            tun_descriptor: TunDescriptor::MaybeInherited,
            installed: prev.installed,
            stale: prev.stale.into_iter().map(StaleRecord::from).collect(),
        }
    }
}

impl VersionedState for RouteState {
    const FILE_NAME: &'static str = STATE_FILE_NAME;
    const ROLE: Role = Role::OsRecord;
}

// Asserted per schema so a break in the Prev chain fails at the broken link.
util::assert_contiguous!(RouteStateV1);
util::assert_contiguous!(RouteStateV2);
util::assert_contiguous!(RouteStateV3);
util::assert_contiguous!(RouteStateV4);
util::assert_contiguous!(RouteStateV5);
util::assert_contiguous!(RouteState);

// Canonical form ======================================================================================================

/// Reduce a list of route-provenance groups to canonical form:
///
/// - groups sharing an identity (`tun_name`, `server_ip`, `interface_name`,
///   `original_gateway`, `route_form`: the tuple that determines the teardown
///   argv a group emits; and `tun_descriptor`, which decides whether its splits
///   are deleted) merge into one whose `installed` is the union;
/// - each surviving group keeps only the ids whose
///   [recovery](RouteId::recovery) [stays recorded](RouteRecovery::stays_recorded),
///   since one with no delete can never drain and would pin the group non-empty
///   forever;
/// - a group left with an empty `installed` is dropped.
///
/// Two groups with the same identity would otherwise emit byte-identical
/// teardown commands: the second is either never confirmed (permanently stuck
/// bookkeeping) or, on macOS's unscoped split-route deletes, removes whatever a
/// third party claimed after the first delete freed the prefix. The sole shared
/// entry point for every path that folds a group into a persisted
/// `stale`/`installed` set, sweep and crash recovery alike.
pub fn coalesce(groups: Vec<StaleRecord>) -> Vec<StaleRecord> {
    let mut merged: Vec<StaleRecord> = Vec::new();
    for g in groups {
        match merged.iter_mut().find(|m| {
            m.tun_name == g.tun_name
                && m.server_ip == g.server_ip
                && m.interface_name == g.interface_name
                && m.original_gateway == g.original_gateway
                && m.route_form == g.route_form
                && m.tun_descriptor == g.tun_descriptor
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
        let (tun, server_ip, tun_descriptor) = (&g.tun_name, g.server_ip, g.tun_descriptor);
        g.installed.retain(|id| {
            let recovery = id.recovery(server_ip, tun_descriptor);
            if recovery.stays_recorded() {
                return true;
            }
            if recovery.drop_is_expected() {
                tracing::debug!(%tun, route = ?id, ?recovery, "recorded route needs no delete — dropping it");
            } else {
                tracing::warn!(
                    %tun,
                    %server_ip,
                    "route-provenance group names a route with no possible teardown command — dropping it"
                );
            }
            false
        });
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
