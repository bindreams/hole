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
//! over it. The one exception is [`discard_unreadable`].
//!
//! A record counts only until the computer restarts: see [`BootId`].

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use util::versioned_file::{
    Change, DefaultPlacement, Loaded, Obsolete, Role, Schema, StoreError, UpdateOutcome, VersionedFile, VersionedState,
    WhyUnreadable,
};

use super::split::HALVES;
use super::RouteId;
use crate::gateway::NextHop;

// Types ===============================================================================================================

/// The server-bypass route's form when this record's own routes went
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

impl From<NextHop> for RouteForm {
    fn from(next_hop: NextHop) -> Self {
        match next_hop {
            NextHop::Via(_) => Self::Via,
            NextHop::OnLink => Self::OnLink,
        }
    }
}

/// Windows: the LUIDs of the interfaces a session added its routes on. A LUID outlives a rename of its interface, which
/// a recorded name does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteLuids {
    /// The TUN, which carries the splits.
    pub tun: u64,
    /// The interface of the route to the server, which carries the server bypass.
    pub uplink: u64,
}

/// Names one start of the computer's kernel, with which its route table begins anew: a full boot or a **Restart**. Sleep,
/// hibernation and a Windows power-on with Fast Startup keep the kernel, the routes and this name. Only compared with
/// another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootId(String);

impl BootId {
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What a recovery knows of this start of the computer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThisBoot {
    /// `None` if the system does not tell.
    pub id: Option<BootId>,
    /// Whether no bridge can have added a route in it yet.
    pub first_recovery: bool,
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
    /// The gateway of `install`'s route to the server, which the server bypass
    /// went through when `installed` names one. `None` for an on-link route,
    /// and for a record migrated from schema 1 or 2.
    pub original_gateway: Option<IpAddr>,
    /// The form the server bypass was installed in — see [`RouteForm`]. Says
    /// nothing when `installed` names no bypass.
    pub route_form: RouteForm,
    /// `None` on macOS, and for a record that names its interfaces only by
    /// name, as every one older than schema 5 does. Windows deletes no route
    /// of such a record.
    pub luids: Option<RouteLuids>,
    /// The start of the computer in which the routes were added. `None` if the
    /// system did not tell, and for a record that an older release wrote.
    pub boot: Option<BootId>,
    /// The routes that run got into the table. Recovery deletes these and
    /// nothing else — see [`RouteId`] for the delete-side selectivity this
    /// provides on top of.
    pub installed: Vec<RouteId>,
}

// Schema history ------------------------------------------------------------------------------------------------------
//
// Each version is its own frozen type, linked to the one before it. The file's
// framing carries the version, so no type below holds it.
//
// The releases of schemas 3 and 4 could record the routes of earlier sessions too, under `stale`. That field is not
// read: docs/contributing/architecture/route-ownership.md#the-record.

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

/// Schema 2: like [`RouteState`] but without `original_gateway` — the gateway a
/// v2 record's own routes used was never persisted.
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
}

impl Schema for RouteStateV3 {
    const VERSION: u32 = 3;
    type Prev = RouteStateV2;

    /// The gateway v2 never persisted stays unknown.
    fn upgrade(prev: RouteStateV2) -> Self {
        Self {
            tun_name: prev.tun_name,
            server_ip: prev.server_ip,
            interface_name: prev.interface_name,
            original_gateway: None,
            installed: prev.installed,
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
}

impl Schema for RouteStateV4 {
    const VERSION: u32 = 4;
    type Prev = RouteStateV3;

    /// No older schema had an on-link bypass.
    fn upgrade(prev: RouteStateV3) -> Self {
        Self {
            tun_name: prev.tun_name,
            server_ip: prev.server_ip,
            interface_name: prev.interface_name,
            original_gateway: prev.original_gateway,
            route_form: RouteForm::Via,
            installed: prev.installed,
        }
    }
}

/// The form whose delete finds the bypass a release before schema 5 added for `server_ip` and recorded as `recorded`.
fn form_before_schema_5(server_ip: IpAddr, recorded: RouteForm) -> RouteForm {
    match server_ip {
        IpAddr::V4(_) => recorded,
        // macOS made a host route of the add by interface. No delete on Windows uses a record that old.
        IpAddr::V6(_) => RouteForm::Via,
    }
}

/// Schema 5, the current one.
impl Schema for RouteState {
    const VERSION: u32 = 5;
    type Prev = RouteStateV4;

    /// Each half becomes the split of its own prefix.
    fn upgrade(prev: RouteStateV4) -> Self {
        Self {
            tun_name: prev.tun_name,
            server_ip: prev.server_ip,
            interface_name: prev.interface_name,
            original_gateway: prev.original_gateway,
            route_form: form_before_schema_5(prev.server_ip, prev.route_form),
            luids: None,
            boot: None,
            installed: prev.installed.into_iter().map(RouteId::from).collect(),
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
util::assert_contiguous!(RouteState);

// I/O =================================================================================================================

/// The route record's file. Every read and write of it goes through this type.
pub type RouteFile = VersionedFile<RouteState>;

pub fn file(state_dir: &Path) -> RouteFile {
    VersionedFile::new(state_dir)
}

/// What a caller that acts on route records finds in the file.
#[derive(Debug)]
pub enum Found {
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
pub fn read(file: &RouteFile) -> Found {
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

/// Takes an unreadable record out of the way, for the one caller that knows that no route it names can still be in the
/// table: every other one leaves it ([`Role::OsRecord`]). It becomes a backup that nothing reads. Returns whether there
/// was one.
pub fn discard_unreadable(file: &RouteFile) -> Result<bool, StoreError> {
    let (unreadable, _) = file.update(&DefaultPlacement::default(), |observed| {
        let unreadable = match &observed.loaded {
            Loaded::Current { .. } => false,
            Loaded::Absent => false,
            Loaded::Obsolete { .. } => false,
            Loaded::Newer { .. } => true,
            Loaded::Corrupt { .. } => true,
            Loaded::Unreadable { .. } => true,
        };
        match unreadable {
            true => (Change::MoveAside, true),
            false => (Change::Keep, false),
        }
    })?;
    Ok(unreadable)
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod state_tests;
