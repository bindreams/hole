//! The persisted TARGET both surfaces (lockdown, tunnel) reconcile toward.
//!
//! Distinct from `bridge-lockdown.json`'s `Intent` (a *preference* that
//! survives disconnects): this file records whether the user last asked to be
//! connected, and with whose config; see
//! `docs/contributing/architecture/kill-switch.md`. The config itself is read
//! at each connect ([`crate::session_config`]).
//!
//! The file is a `VersionedFile` of role `Decision`, like the sibling
//! `lockdown_state.rs`, but with a different lean on load failure: an
//! unreadable lockdown intent is read as armed (keep protecting); an
//! unreadable target is read as [`Target::Unreadable`], which is neither `Off`
//! nor `Connected`: no authority to connect, and none to disarm either. A
//! file that is absent altogether reads as `Off`.

use std::path::Path;

use hole_common::config::StartupBehavior;
use hole_common::protocol::{ProxyConfig, SessionSource, TunnelMode};
use serde::{Deserialize, Serialize};
use util::versioned_file::{Change, Loaded, Obsolete, Role, Schema, StoreError, VersionedFile, VersionedState};

use crate::boot_session::StartupChoice;
use crate::session_config::NoConfig;
use crate::state_placement::SecretStatePlacement;

// Schema ==============================================================================================================

/// Filename under the bridge's root-owned state directory.
pub const STATE_FILE_NAME: &str = "bridge-target.json";

/// On-disk payload. Only ever holds a *decided* target — [`Target::Unreadable`]
/// is a read-time classification, never a value written to disk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct TargetFile {
    target: PersistedTarget,
}

impl Schema for TargetFile {
    const VERSION: u32 = 2;
    type Prev = TargetFileV1;

    /// Before v2 only the app connected in [`TunnelMode::Full`], and always with the settings; a config with another
    /// mode came from the command line.
    ///
    /// Contract: a v1 target is upgraded only in a state folder whose settings were seeded from the same config, so
    /// that `Settings` names the server the user was connected to.
    ///
    /// The contract does not hold once an older Hole has come back (reinstall, installer rollback, or a copied-over
    /// Hole.app). Its changes are not carried over, so a target it left connected resolves to the server selected in the
    /// settings from before, which may be a different one.
    fn upgrade(prev: TargetFileV1) -> Self {
        let target = match prev.target {
            PersistedTargetV1::Off => PersistedTarget::Off,
            PersistedTargetV1::Connected { config } => PersistedTarget::Connected {
                source: match config.tunnel_mode {
                    TunnelMode::Full => SessionSource::Settings,
                    TunnelMode::SocksOnly => SessionSource::Explicit(config),
                },
            },
        };
        TargetFile { target }
    }
}

/// The user's latest decision: a file this release cannot read is backed up, then replaced.
impl VersionedState for TargetFile {
    const FILE_NAME: &'static str = STATE_FILE_NAME;
    const ROLE: Role = Role::Decision;
}

util::assert_contiguous!(TargetFile);

fn target_file(state_dir: &Path) -> VersionedFile<TargetFile> {
    VersionedFile::new(state_dir)
}

/// The two states that are ever actually persisted. Kept separate from
/// [`Target`] (which additionally has to represent "couldn't read it") so
/// this type can derive `Serialize`/`Deserialize` with no variant that would
/// need to reject being written.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum PersistedTarget {
    Off,
    Connected { source: SessionSource },
}

/// The payload of Hole 0.7.0 to 0.7.2, which kept the whole config of the connection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct TargetFileV1 {
    pub(crate) target: PersistedTargetV1,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum PersistedTargetV1 {
    Off,
    Connected { config: Box<ProxyConfig> },
}

impl Schema for TargetFileV1 {
    const VERSION: u32 = 1;
    type Prev = Obsolete<0>;

    fn upgrade(prev: Obsolete<0>) -> Self {
        match prev {}
    }
}

impl VersionedState for TargetFileV1 {
    const FILE_NAME: &'static str = STATE_FILE_NAME;
    const ROLE: Role = Role::Decision;
}

/// [`Target`]'s `Dump` impl below exists because `Target` has no `Serialize`
/// to fall through to. The on-disk types do: a `dump!` on one would render the
/// serde tree and never reach `ProxyConfig::dump`, so each has its own impl. They
/// are private to this crate, but visibility does not make a secret safe: a later
/// `pub` or a `dump!` inside the crate would leak the config.
///
/// Destructured rather than field-accessed: a new field fails compilation
/// until someone decides whether it is a secret, where a `self.field` list
/// would let it vanish from the dump silently.
impl dump::Dump for TargetFile {
    fn dump(&self) -> dump::DumpValue {
        use dump::DumpValue;
        let TargetFile { target } = self;
        DumpValue::Map(vec![(DumpValue::String("target".into()), target.dump())])
    }
}

impl dump::Dump for PersistedTarget {
    fn dump(&self) -> dump::DumpValue {
        use dump::DumpValue;
        match self {
            PersistedTarget::Off => DumpValue::String("off".to_string()),
            PersistedTarget::Connected { source } => source.dump(),
        }
    }
}

impl dump::Dump for TargetFileV1 {
    fn dump(&self) -> dump::DumpValue {
        use dump::DumpValue;
        let TargetFileV1 { target } = self;
        DumpValue::Map(vec![(DumpValue::String("target".into()), target.dump())])
    }
}

impl dump::Dump for PersistedTargetV1 {
    fn dump(&self) -> dump::DumpValue {
        use dump::DumpValue;
        match self {
            PersistedTargetV1::Off => DumpValue::String("off".to_string()),
            PersistedTargetV1::Connected { config } => config.dump(),
        }
    }
}

// Target ==============================================================================================================

/// What both surfaces reconcile toward. A closed classification rather than
/// a bool-plus-source, so "the user asked to be connected" and "we could not
/// find out" cannot be confused — the same shape `Intent` already uses for
/// the sibling lockdown-preference file, and for the same reason: conflating
/// them is a policy bug, not a representation nicety.
///
/// Holds a [`SessionSource`], which can hold a `ServerAddress` — see
/// [`Dump`](dump::Dump) below and `docs/contributing/architecture/redaction.md`.
#[derive(Debug, Clone, PartialEq)]
pub enum Target {
    /// The file parsed at the current schema and records no connection.
    Off,
    /// The file parsed at the current schema and records the connection the
    /// user asked for.
    Connected { source: SessionSource },
    /// No file at all, or a file that failed to read/parse/version-check.
    /// Authorises neither surface: not "connect" (there is nothing to
    /// connect to) and not "disarm" (losing the record is not the user
    /// asking to disconnect). See [`crate::reconciler::cover_step`] and
    /// [`crate::reconciler::tunnel_step`], both of which resolve this to
    /// `Hold`.
    Unreadable,
}

impl From<PersistedTarget> for Target {
    fn from(p: PersistedTarget) -> Self {
        match p {
            PersistedTarget::Off => Target::Off,
            PersistedTarget::Connected { source } => Target::Connected { source },
        }
    }
}

/// The one `Loaded` -> [`Target`] match. A missing file is a fresh install or a wiped state dir, not consent to
/// connect (`Off`); every file this release cannot read is `Unreadable`, which additionally refuses to authorise a
/// disarm, as a bare `Off` would not.
fn target_of(loaded: &Loaded<TargetFile>) -> Target {
    match loaded {
        Loaded::Absent => Target::Off,
        Loaded::Current { value, .. } => value.target.clone().into(),
        Loaded::Obsolete { .. } => Target::Unreadable,
        Loaded::Newer { .. } => Target::Unreadable,
        Loaded::Corrupt { .. } => Target::Unreadable,
        Loaded::Unreadable { .. } => Target::Unreadable,
    }
}

/// Load the target. See [`target_of`] for how each failure reads.
///
/// `pub(crate)`, not `pub`: [`apply`] is the only write surface, but a *read*
/// still has legitimate callers outside it (boot-time reporting, `Status`) —
/// only the write side is the thing multiple racing callers must not bypass.
pub(crate) fn load(state_dir: &Path) -> Target {
    target_of(&target_file(state_dir).observe().loaded)
}

// On-disk form ========================================================================================================

/// Passing [`Target::Unreadable`] is a caller error — there is no on-disk
/// representation for "couldn't read it", so this asserts in debug builds
/// and, in release, is treated as [`Target::Off`] rather than silently
/// writing nothing.
fn persisted(target: &Target) -> PersistedTarget {
    match target {
        Target::Off => PersistedTarget::Off,
        Target::Connected { source } => PersistedTarget::Connected { source: source.clone() },
        Target::Unreadable => {
            debug_assert!(false, "Target::Unreadable has no on-disk form");
            PersistedTarget::Off
        }
    }
}

// Apply ===============================================================================================================

/// The only write surface for `bridge-target.json`. Reads the current target
/// *fresh* under the file's in-process lock — never a value captured before
/// it, which is what makes a session-event write and the `hole bridge
/// unlock` escape's write compose correctly instead of racing — applies `f`,
/// and stores the result, all inside one `VersionedFile::update`. The lock is a
/// leaf: `f` does no I/O and takes no other lock. Another process is excluded
/// by `BridgeLiveness`, not here.
///
/// A target `f` leaves as it found it is not rewritten, and one it returns as
/// [`Target::Unreadable`] (e.g. `target_after`'s `CutoverRestart`/`Blipped`/
/// `ProcessExiting` arms passing an already-unreadable target through) leaves
/// the file untouched — a real, reachable case, not a caller error, and one
/// that has no on-disk form. A file this release cannot read is backed up
/// before a decided target replaces it.
///
/// Every writer of the target goes through this: the session-event path
/// (`apply(state_dir, place, |current| target_after(current, event))`, called
/// via `spawn_blocking` from the daemon's async contexts, since this function
/// is sync); the connect/disconnect IPC handlers; and the `hole bridge
/// unlock` escape (`apply(state_dir, place, |_| Target::Off)`, unconditional,
/// called directly since it is already sync, off any runtime).
pub(crate) fn apply(
    state_dir: &Path,
    place: &SecretStatePlacement,
    f: impl FnOnce(Target) -> Target,
) -> Result<Target, StoreError> {
    target_file(state_dir)
        .update(place, |observed| {
            let current = target_of(&observed.loaded);
            let next = f(current.clone());
            let change = match (&next, &observed.loaded) {
                (Target::Unreadable, _) => Change::Keep,
                (_, Loaded::Current { .. }) if next == current => Change::Keep,
                _ => Change::Store(TargetFile {
                    target: persisted(&next),
                }),
            };
            (change, next)
        })
        .map(|(next, _)| next)
}

// Startup =============================================================================================================

/// What the bridge should reconcile toward when it starts, given the
/// persisted target and the startup setting: one decider,
/// not two — it produces the target before reconciliation, which
/// therefore has exactly one input.
///
/// A choice that is [`StartupChoice::NotDue`] or [`StartupChoice::Commanded`]
/// returns `persisted`, ignoring `behavior`. One that is [`StartupChoice::Due`]:
///
/// - `DoNotConnect` always writes `Off`, regardless of what was persisted.
/// - `RestoreLastState` leaves the persisted target exactly as read —
///   `Connected`, `Off`, and `Unreadable` all pass through unchanged.
/// - `AlwaysConnect` keeps an already-`Connected` target as-is, whatever its
///   source; over `Off`/`Unreadable` it connects from the settings, an Unblock
///   before this start included. Where `config` says that they give nothing to
///   connect with, it leaves the target as read: a `Connected` that cannot
///   start would hold a leftover block nobody asked for.
pub fn resolve_startup_target(
    persisted: Target,
    behavior: StartupBehavior,
    choice: StartupChoice,
    config: &Result<(), NoConfig>,
) -> Target {
    match (choice, behavior) {
        (StartupChoice::NotDue, _) => persisted,
        (StartupChoice::Commanded, _) => persisted,
        (StartupChoice::Due, StartupBehavior::DoNotConnect) => Target::Off,
        (StartupChoice::Due, StartupBehavior::RestoreLastState) => persisted,
        (StartupChoice::Due, StartupBehavior::AlwaysConnect) => connected(persisted, config),
        // Unknown takes the answer that leaves the person connected.
        (StartupChoice::Unknown, StartupBehavior::DoNotConnect) => persisted,
        (StartupChoice::Unknown, StartupBehavior::RestoreLastState) => persisted,
        (StartupChoice::Unknown, StartupBehavior::AlwaysConnect) => connected(persisted, config),
    }
}

/// `persisted` if it is connected, else a connection from the settings if they give one.
fn connected(persisted: Target, config: &Result<(), NoConfig>) -> Target {
    let from_settings = Target::Connected {
        source: SessionSource::Settings,
    };
    match (persisted, config) {
        (Target::Connected { source }, _) => Target::Connected { source },
        (Target::Off, Ok(())) => from_settings,
        (Target::Off, Err(_)) => Target::Off,
        (Target::Unreadable, Ok(())) => from_settings,
        (Target::Unreadable, Err(_)) => Target::Unreadable,
    }
}

// Dump ================================================================================================================

/// `Target::Connected` can hold a `ServerAddress` (via `SessionSource` ->
/// `ProxyConfig` -> `ServerEntry` -> `ServerAddress`), so it needs its own
/// `Dump` impl — the same ladder trap `ServerEntry`'s and `ProxyConfig`'s
/// own `Dump` impls exist to close (see their doc comments in
/// `hole_common::config`/`hole_common::protocol`). `SessionSource` already
/// redacts the address and the password; this impl exists only to route a
/// `dump!(&target)` call down to it instead of silently falling through to
/// the (non-existent, since `Target` has no `Serialize`) derive ladder.
impl dump::Dump for Target {
    fn dump(&self) -> dump::DumpValue {
        use dump::DumpValue;
        match self {
            Target::Off => DumpValue::String("off".to_string()),
            Target::Unreadable => DumpValue::String("unreadable".to_string()),
            Target::Connected { source } => source.dump(),
        }
    }
}

// SessionEvent / target_after =========================================================================================

/// A named cause for a session ending or persisting, each mapped to a
/// deliberate target transition by [`target_after`]. As with
/// `decide_cover_recovery` (`tun-engine`), an enum whose author must supply a
/// case for every cause is what stops a fresh transition site from picking an
/// existing variant "by elimination".
///
/// A user's Disconnect is not one of them: it ends more than a session
/// (`ProxyManager::disconnect_and_open`).
///
/// Do not collapse any two variants onto their shared consequence.
/// `CutoverRestart`, `Blipped`, and `ProcessExiting` all leave the target
/// unchanged, but arise
/// from three unrelated events (an update cutover, a session made again, and a
/// clean machine shutdown). Merging on shared consequence reproduces the
/// exact defect this type exists to remove.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEvent {
    /// The system gave up on the target: an unexpected session death
    /// observed by a health check.
    GaveUp,
    /// An update cutover: the new bridge process is expected to adopt this
    /// same target immediately, so it must survive across the restart.
    CutoverRestart,
    /// The session is ended to be made again at once. Reconciliation working,
    /// not a decision to disconnect.
    Blipped,
    /// A clean machine shutdown (launchd SIGTERM / SCM Stop with no cutover
    /// marker present). Must NOT be confused with a Disconnect: a user who
    /// asked for reconnect-on-boot never authorised a disconnect just
    /// because the machine is rebooting.
    ProcessExiting,
}

impl SessionEvent {
    /// Whether this event carries its own explanation of why the session
    /// ended, which teardown must therefore NOT clear.
    ///
    /// A classifier method rather than a comparison at the call site: that is
    /// the one place a new variant has to answer this question, instead of
    /// silently inheriting whichever side of an `!=` it happens to fall on.
    /// `check_health` sets `last_error`/`death_reason` to explain a `GaveUp`
    /// teardown; clearing them there would erase the explanation before
    /// the GUI toast ever reads it. Every other cause arrives with no
    /// explanation of its own, so the stale one from a previous failed start
    /// is cleared.
    pub fn preserves_death_reason(self) -> bool {
        match self {
            SessionEvent::GaveUp => true,
            SessionEvent::CutoverRestart | SessionEvent::Blipped | SessionEvent::ProcessExiting => false,
        }
    }
}

impl SessionEvent {
    /// The target that the standing cover of a session from `source` is settled by, over the one on record.
    ///
    /// A session that is made again is wanted whatever the record says: one can run that could not be saved.
    pub(crate) fn cover_target(self, source: &SessionSource, recorded: Target) -> Target {
        match self {
            SessionEvent::GaveUp => recorded,
            SessionEvent::CutoverRestart => recorded,
            SessionEvent::Blipped => Target::Connected { source: source.clone() },
            SessionEvent::ProcessExiting => recorded,
        }
    }
}

/// The single pure decision: given the current target and a named cause,
/// what should the target become? Exhaustive over both axes (no wildcard
/// arm) so a new `SessionEvent` variant, or a new `Target` variant, is a
/// compile error here — the same idiom `decide_cover_recovery` uses.
///
/// `CutoverRestart` and `Blipped` leave a `Connected` target unchanged; that
/// is the whole reason a cutover disarms rather than releases the cover
/// (see `crate::reconciler`).
///
/// Over [`Target::Unreadable`]: there is no source to preserve, so an event
/// that would otherwise "leave the target unchanged" leaves it `Unreadable`
/// (nothing to lose by not deciding); an event that reaches a definite
/// outcome regardless of the prior value (`GaveUp`) still
/// lands on the same definite `Off` it would from a known `Connected`
/// target — the system's give-up is not made
/// less real by the file having been corrupt.
pub fn target_after(current: Target, ev: SessionEvent) -> Target {
    match (current, ev) {
        (_, SessionEvent::GaveUp) => Target::Off,
        (current, SessionEvent::CutoverRestart) => current,
        (current, SessionEvent::Blipped) => current,
        (current, SessionEvent::ProcessExiting) => current,
    }
}

#[cfg(test)]
#[path = "target_tests.rs"]
mod target_tests;
