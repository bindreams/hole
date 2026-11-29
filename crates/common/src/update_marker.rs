//! Cross-privilege update-in-progress marker. Written by the privileged bridge
//! to the SERVICE log dir (GUI-readable across the privilege boundary, the
//! tombstone precedent) at cutover start; cleared unconditionally by the next
//! bridge's post-bind sweep. Does double duty: (1) GUI no-surprise-Disconnected
//! for a READABLE marker (`observed_running` holds the last snapshot while one
//! is set; a marker naming no identifiable driver reports the failed update
//! instead), (2) the bridge shutdown disarms the lockdown guard while it is set
//! (cover persists).
//!
//! Only one reader needs the driver — the GUI resolving its liveness.
//! Every other reader asks [`is_present`], so a marker it cannot parse still
//! counts as a cutover claim — but a read that could not establish whether a
//! marker exists at all does not, since it carries no evidence of one.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use util::versioned_file::{
    Change, CreateOutcome, Loaded, Obsolete, Placement, Role, Schema, StoreError, UnreadableKind, UpdateOutcome,
    VersionedFile, VersionedState,
};

/// Fixed marker filename (single-occupancy: one cutover per machine). The GUI
/// finds it by this constant, not by enumeration.
pub const MARKER_FILE: &str = "update-in-progress.json";

/// What [`read`] found. `Unreadable` carries no reason: every reader treats
/// "present but unidentifiable" the same way, so the reason is logged where it is detected.
#[derive(Debug)]
pub enum Marker {
    Absent,
    /// A marker file EXISTS but its driver cannot be identified — a regular file
    /// that could not be opened, an unparseable body, a marker version this build
    /// does not know, or a driver identity record that did not restore here
    /// (one cosca refuses for its version, platform or pid, among others). A
    /// cutover claim either way.
    Unreadable,
    /// Whether a marker exists could not be established: the directory did not
    /// open, the name holds something that is not a regular file, or the name
    /// could not be examined after a failed read. NOT a claim — none of these is
    /// evidence a marker is there — so readers pass it through rather than
    /// report a cutover they could never retract.
    Indeterminate,
    /// A marker whose driver identity restored here: the process whose death abandons the cutover.
    Present(cosca::identity::ProcessId),
}

/// The marker's payload. The file is `{"version": <VERSION>, "driver": ...}`: the version is the framing's, and the
/// previous release (which declares `deny_unknown_fields`) reads exactly these two keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkerInfo {
    /// The cutover DRIVER's persisted identity — the process whose death means
    /// the cutover is abandoned (the detached child on Windows; the inline actor
    /// on macOS). `(pid, raw kernel start token)`, so a recycled pid never
    /// restores to it and there is no failed-probe value to special-case.
    pub driver: cosca::identity::ProcessIdRecord,
}

impl Schema for MarkerInfo {
    const VERSION: u32 = 3;
    type Prev = Obsolete<2>;

    fn upgrade(prev: Obsolete<2>) -> Self {
        match prev {}
    }
}

/// A claim on the name: a store is refused over a marker this release cannot read, and a remove takes it whatever it
/// holds, so a schema bump across the cutover never strands it.
impl VersionedState for MarkerInfo {
    const FILE_NAME: &'static str = MARKER_FILE;
    const ROLE: Role = Role::Claim;
}

util::assert_contiguous!(MarkerInfo);

fn marker_file(log_dir: &Path) -> VersionedFile<MarkerInfo> {
    VersionedFile::new(log_dir)
}

/// Where the marker is written: the log directory is handed to `owner` (never secured further), and the file is
/// `0o644` on unix, because the GUI reads it across the privilege boundary and the default `0o600` from a root-daemon
/// umask would silently break that read.
struct MarkerPlacement {
    owner: Option<(u32, u32)>,
}

impl Placement for MarkerPlacement {
    fn owner(&self) -> Option<(u32, u32)> {
        self.owner
    }

    fn prepare_dir(&self, _dir: &util::dir::Dir) -> io::Result<()> {
        Ok(())
    }

    fn prepare_tmp(&self, _tmp: &File) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            _tmp.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        }
        Ok(())
    }
}

/// The SERVICE log directory (where the privileged bridge writes its logs and
/// the marker).
///
pub fn service_log_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into()))
            .join("hole")
            .join("logs")
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/var/log/hole")
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        PathBuf::from("/var/log/hole")
    }
}

/// Claim the marker as the single-occupancy cutover claim: `Taken` if anything is already at the name, a marker this
/// release cannot read included. Collapses the check and the claim into one atomic op, so two concurrent cutover
/// requests cannot both win (the loser gets `Taken` → 409). A reader never sees a partial file.
///
/// `owner` hands the marker to the elevated-run user (a user-scoped elevated bridge writes into the user's profile);
/// `None` for the root daemon, whose service log dir is root-owned by design. A lost claim only removes its own staged
/// temp, so the existing marker's ownership is never disturbed.
pub fn claim(log_dir: &Path, info: &MarkerInfo, owner: Option<(u32, u32)>) -> Result<CreateOutcome, StoreError> {
    marker_file(log_dir).create_new(info, &MarkerPlacement { owner })
}

/// Read the marker, distinguishing "no cutover was claimed" from "a cutover was
/// claimed by a driver this build cannot identify" from "whether one was claimed
/// could not be established".
///
/// Through a [`util::dir::ReadDir`], for the GUI and the bridge alike: the bridge reads it as root
/// or SYSTEM in a log directory a user may own, where a link or a FIFO planted at
/// the name must be neither followed nor waited for.
///
/// A read inside [`stamp_driver`]'s replace can answer `Marker::Absent` for a marker that exists, on Windows; see
/// [`util::versioned_file`].
pub fn read(log_dir: &Path) -> Marker {
    marker_of(marker_file(log_dir).observe().loaded)
}

/// What a read of the marker file means: the one place a [`Loaded`] becomes a [`Marker`].
fn marker_of(loaded: Loaded<MarkerInfo>) -> Marker {
    match loaded {
        Loaded::Absent => Marker::Absent,
        Loaded::Current { value, .. } => marker_for(
            &value,
            crate::identity_record::RecordVerdict::of(cosca::identity::ProcessId::try_from(&value.driver)),
        ),
        Loaded::Obsolete { .. } => Marker::Unreadable,
        Loaded::Newer { .. } => Marker::Unreadable,
        Loaded::Corrupt { .. } => Marker::Unreadable,
        Loaded::Unreadable { kind, .. } => match kind {
            // The directory did not open: nothing established that a marker is there.
            UnreadableKind::Directory => Marker::Indeterminate,
            // A claim requires a regular FILE; anything else at the name (a link, a FIFO, a directory) is not a
            // marker and asserts nothing about a cutover. `error!`, not `warn!`: it is not an environmental io
            // failure, it is a name nothing in hole can produce.
            UnreadableKind::NotAFile => {
                tracing::error!(
                    "the update marker name holds something that is not a regular file; it claims no cutover"
                );
                Marker::Indeterminate
            }
            // The file is there and could not be read (a Windows sharing violation): a claim.
            UnreadableKind::File => Marker::Unreadable,
            // The read failed and the name could not be examined: no evidence a marker is there.
            UnreadableKind::Unprobed => Marker::Indeterminate,
        },
    }
}

/// What a current-schema marker means, given the verdict on its driver record. Only a restored driver can be
/// watched, so every other verdict is a claim whose driver cannot be identified. On Windows a mask ends when its
/// driver dies, and one with no driver to watch would never end in the wedge the marker exists to catch.
///
/// `Transient` (this host's boot session could not be read) arises only on Linux, where no Hole GUI ships. It reads
/// `Unreadable` all the same: the record may name a live driver, but nothing here can watch it.
///
/// The previous release stamps a record this build refuses (record version 1); the limit that leaves is stated in
/// docs/contributing/architecture/update-cutover.md, and a later cosca record bump is the same case.
fn marker_for(info: &MarkerInfo, verdict: crate::identity_record::RecordVerdict) -> Marker {
    use crate::identity_record::RecordVerdict;
    match verdict {
        RecordVerdict::Valid(id) => {
            note_restored(&info.driver);
            Marker::Present(id)
        }
        RecordVerdict::Refused(e) => {
            note_unrestored(&info.driver, "is refused for its contents", &e);
            Marker::Unreadable
        }
        RecordVerdict::Transient(e) => {
            note_unrestored(&info.driver, "could not be checked on this host", &e);
            Marker::Unreadable
        }
        RecordVerdict::Unrecognised(e) => {
            note_unrestored(&info.driver, "failed with an error this build does not classify", &e);
            Marker::Unreadable
        }
    }
}

/// The driver record, and the reason it did not restore, last logged at `warn!`. The marker is read on every bridge
/// exchange, so a reason is logged once, when it first appears for a record, and at `debug!` after.
static UNRESTORED_DRIVER: std::sync::Mutex<Option<(cosca::identity::ProcessIdRecord, &'static str)>> =
    std::sync::Mutex::new(None);

fn note_unrestored(driver: &cosca::identity::ProcessIdRecord, reason: &'static str, e: &cosca::error::Error) {
    let first = {
        let mut last = UNRESTORED_DRIVER
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let first = !matches!(last.as_ref(), Some((logged, r)) if logged == driver && *r == reason);
        *last = Some((driver.clone(), reason));
        first
    };
    match first {
        true => tracing::warn!(
            reason,
            error = e as &dyn std::error::Error,
            "the update marker's driver identity record did not restore; the marker names no driver to watch"
        ),
        false => tracing::debug!(
            reason,
            error = e as &dyn std::error::Error,
            "the update marker's driver identity record did not restore"
        ),
    }
}

/// A record that restores ends its logged failure, so a later one is logged again.
fn note_restored(driver: &cosca::identity::ProcessIdRecord) {
    let mut last = UNRESTORED_DRIVER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if last.as_ref().is_some_and(|(logged, _)| logged == driver) {
        *last = None;
    }
}

/// Whether a cutover has been CLAIMED, whatever shape the claim is in. A marker
/// file that exists but cannot be opened — a Windows sharing violation, the
/// exact case the post-sweep re-check guards — counts as present.
/// [`Marker::Indeterminate`] does not: nothing established that a marker is
/// there, and answering `true` would make the re-check refuse every start
/// forever with no way for the sweep to end it.
pub fn is_present(log_dir: &Path) -> bool {
    matches!(read(log_dir), Marker::Unreadable | Marker::Present(_))
}

/// Unconditionally remove the marker by known path. NOT parse-then-clear: a
/// from->to schema bump across the cutover must never strand it. Absent is Ok.
pub fn clear(log_dir: &Path) -> io::Result<()> {
    let ((), outcome) = marker_file(log_dir)
        .update(&MarkerPlacement { owner: None }, |_| (Change::Remove, ()))
        .map_err(io_error)?;
    match outcome {
        UpdateOutcome::Removed | UpdateOutcome::Absent => Ok(()),
        // `Role::Claim` removes whatever it finds, and a `Remove` neither stores nor leaves unchanged.
        UpdateOutcome::Kept | UpdateOutcome::MovedAside(_) | UpdateOutcome::Stored | UpdateOutcome::Unchanged => {
            debug_assert!(false, "clearing the update marker answered {outcome:?}");
            Err(io::Error::other(format!(
                "clearing the update marker answered {outcome:?}"
            )))
        }
    }
}

/// What [`stamp_driver`] refuses with: there is no readable marker to name the driver in.
#[derive(Debug)]
pub struct NoMarkerToStamp;

impl std::fmt::Display for NoMarkerToStamp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no readable update marker to stamp the cutover driver into")
    }
}

impl std::error::Error for NoMarkerToStamp {}

/// Overwrite the marker's driver identity in place. The Windows cutover initiator stamps the frozen child's identity
/// here so the marker names the driver, not the initiator.
///
/// Anything but a current-schema marker is an `Err`. Succeeding there would leave the marker naming the INITIATOR,
/// which the cutover then stops, and the GUI would resolve that identity as dead and report a failed update on a
/// successful one. Failing costs nothing: the caller kills the still-suspended child and clears the marker, so no
/// cutover is claimed.
///
/// The driver record already there is not looked at, so one that did not restore (the marker then reads as
/// [`Marker::Unreadable`]) is replaced.
pub fn stamp_driver(log_dir: &Path, driver: &cosca::identity::ProcessIdRecord) -> io::Result<()> {
    let (_, outcome) = marker_file(log_dir)
        .update(&MarkerPlacement { owner: None }, |observed| match &observed.loaded {
            Loaded::Current { .. } => (Change::Store(MarkerInfo { driver: driver.clone() }), ()),
            _ => (Change::Keep, ()),
        })
        .map_err(io_error)?;
    match matches!(outcome, UpdateOutcome::Stored) {
        true => Ok(()),
        false => Err(io::Error::other(NoMarkerToStamp)),
    }
}

/// The error of an `io::Result` function of this module: an I/O error as it is, anything else wrapped.
fn io_error(e: StoreError) -> io::Error {
    match e {
        StoreError::Io(e) => e,
        other => io::Error::other(other),
    }
}

#[cfg(test)]
#[path = "update_marker_tests.rs"]
mod update_marker_tests;
