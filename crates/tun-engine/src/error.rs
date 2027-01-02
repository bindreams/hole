//! Error types for tun-engine submodules.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::gateway::GatewayError;
use crate::routing::{state, RouteId};

/// Errors surfaced by the `routing` module: gateway discovery and route
/// table manipulation.
#[derive(Debug, Error)]
pub enum RoutingError {
    /// Gateway failure; log it as an error value, so its `source()` chain is rendered.
    #[error("gateway detection failed: {0}")]
    Gateway(#[source] GatewayError),
    #[error("route setup failed: {0}")]
    RouteSetup(String),
    /// The route record is newer than this release, corrupt, or its read fails.
    /// It may name routes an earlier run left behind, so nothing is installed
    /// over it and it is left as it is. `Display` names the path: it is for
    /// the log, not a toast; use [`RoutingError::redacted`] for a toast.
    #[error("{}", state_unreadable(path, &path.display()))]
    StateUnreadable { path: PathBuf },
    /// macOS: another program replaced the pf rules while Hole read them. The same call may succeed when it is made
    /// again; the caller that can be cancelled is the one that repeats it.
    #[error("another program changed the firewall rules while Hole read them")]
    RulesChanged,
    /// The TUN device closed before the operation on it began, so nothing was changed.
    #[error("Hole's network adapter has closed")]
    TunClosed,
    /// Windows found no interface to add a split route on: the TUN's IPv4 or IPv6 has gone since it was opened, or the TUN
    /// itself has. Its answer does not say which, so this is no proof that the device is lost.
    #[error("Hole's network adapter, or its IPv6, went away while its routes were being added")]
    NoTunInterface,
    #[error(transparent)]
    LeftoverRoutes(#[from] LeftoverRoutes),
    /// The server's address is an IPv6 one that no route leads to, and no network adapter has IPv6.
    #[error("the server has an IPv6 address, and no network adapter on this computer has IPv6")]
    ServerNeedsIpv6,
    /// The TUN has no IPv6 and the computer's could leave beside it, so no route went in.
    #[error("Hole's network adapter has no IPv6, and IPv6 could not be blocked")]
    Ipv6NotBlocked(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The route record could not be written. A route change that it was to record did not run, and after a delete that
    /// it was to record no further one did. `Display` shows the source's kind only: its text can name a path
    /// (`tempfile`'s does), and this reaches a toast.
    #[error("the route record could not be written ({})", .0.kind())]
    RecordNotWritten(#[source] std::io::Error),
}

/// Routes an earlier session left that are not confirmed gone. They stay recorded, and the next start tries again.
#[derive(Debug, Error)]
#[error("routes an earlier session left could not be confirmed deleted: {routes:?}")]
pub struct LeftoverRoutes {
    pub routes: Vec<RouteId>,
    /// The record that names no start of the computer, if it cannot be read either. A person has to delete it before a
    /// restart, so they are told of both at once.
    pub unreadable_record: Option<Box<Path>>,
}

/// `shown`: what the text calls the record at `path`. Its advice clears the record in one go: a restart removes one that
/// names a start of the computer, and a person has to remove the other, first, because Hole can rename it when it starts.
fn state_unreadable(path: &Path, shown: &dyn std::fmt::Display) -> String {
    let advice = match state::start_named_by(record_name(path)) {
        Some(_) => "Restart the computer, then connect again",
        None => "Delete that file in Hole's state folder, restart the computer, then connect again",
    };
    format!("the route record {shown} cannot be read, so no route is added over it. {advice}")
}

fn record_name(path: &Path) -> &std::ffi::OsStr {
    path.file_name().expect("the path of a route record ends in its name")
}

impl RoutingError {
    /// The text for a toast: `Display`, with the record named by its file name
    /// instead of its path. One exhaustive match, so a new variant must choose.
    ///
    /// `RouteSetup` and `Gateway` text is built path-free at its sources: a
    /// write failure names the `io::ErrorKind` only (`state_op_failed`), and
    /// the full error is logged.
    pub fn redacted(&self) -> String {
        match self {
            RoutingError::Gateway(_) => self.to_string(),
            RoutingError::RouteSetup(_) => self.to_string(),
            RoutingError::RulesChanged => self.to_string(),
            RoutingError::TunClosed => self.to_string(),
            RoutingError::NoTunInterface => self.to_string(),
            RoutingError::LeftoverRoutes(_) => self.to_string(),
            RoutingError::ServerNeedsIpv6 => self.to_string(),
            RoutingError::Ipv6NotBlocked(_) => self.to_string(),
            RoutingError::RecordNotWritten(_) => self.to_string(),
            RoutingError::StateUnreadable { path } => state_unreadable(path, &record_name(path).to_string_lossy()),
        }
    }
}

/// What was asked of a state file when it failed: the user is told which, so a clear is not "written".
#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StateOp {
    /// A store or a rewrite.
    Write,
    /// A removal.
    Clear,
}

#[cfg(any(target_os = "macos", test))]
impl StateOp {
    fn past_tense(self) -> &'static str {
        match self {
            StateOp::Write => "written",
            StateOp::Clear => "cleared",
        }
    }
}

#[cfg(any(target_os = "macos", test))]
impl RoutingError {
    /// A state file under `what` could not be written or cleared (`op`). The toast text names the
    /// error's kind only (`tempfile`'s error text names the path); the full
    /// error goes to the log.
    pub(crate) fn state_op_failed(op: StateOp, what: &str, e: &util::versioned_file::StoreError) -> Self {
        use util::versioned_file::StoreError;
        let done = op.past_tense();
        tracing::error!(error = e as &dyn std::error::Error, "{what} could not be {done}");
        let kind = match e {
            StoreError::Io(e) => e.kind(),
            StoreError::Encode(_) => std::io::ErrorKind::InvalidData,
            // The pf records' role replaces what it cannot read, so no store or removal of theirs is refused.
            StoreError::Unreadable { .. } | StoreError::ReadFailed { .. } => {
                unreachable!("a pf record is never refused a store: {e}")
            }
        };
        RoutingError::RouteSetup(format!("{what} could not be {done} ({kind})"))
    }
}

/// A checkpoint of the route record that did not land.
#[derive(Debug, Error)]
pub(crate) enum CheckpointFailure {
    /// Shows the kind only, as [`RoutingError::RecordNotWritten`] does.
    #[error("the route record could not be written ({})", .0.kind())]
    NotWritten(#[source] std::io::Error),
    /// Newer, corrupt, or its read fails: refused, not replaced. Carries the
    /// path for the log; `Display` omits it.
    #[error("the route record cannot be read")]
    RecordUnreadable { path: PathBuf },
}

/// Why `setup_routes` stopped.
#[derive(Debug, Error)]
pub(crate) enum SetupFailure {
    #[error("{0}")]
    Command(#[source] RouteCommandError),
    /// The record of the next command could not be written, so it did not run.
    #[error("{0}")]
    Checkpoint(#[source] CheckpointFailure),
}

impl From<SetupFailure> for RoutingError {
    fn from(failure: SetupFailure) -> Self {
        match failure {
            SetupFailure::Command(e) if e.found_no_tun_interface() => RoutingError::NoTunInterface,
            SetupFailure::Command(e) => RoutingError::RouteSetup(e.to_string()),
            SetupFailure::Checkpoint(e) => e.into(),
        }
    }
}

impl From<CheckpointFailure> for RoutingError {
    fn from(failure: CheckpointFailure) -> Self {
        match failure {
            CheckpointFailure::NotWritten(e) => RoutingError::RecordNotWritten(e),
            CheckpointFailure::RecordUnreadable { path } => RoutingError::StateUnreadable { path },
        }
    }
}

/// A route command that did not succeed: the spawn failed, the child exited
/// non-zero, macOS `route(8)` reported a refusal, or a Windows route call did not
/// succeed. Only the FATAL (install) phase produces one — best-effort cleanup
/// has no error channel at all. See `routing`'s "Execution" section.
///
/// `Display` is PII-free by construction — program name (`route`, or `IP Helper`
/// for a call), position within the phase, and the exit code or the system's error text. A [`RoutingError::RouteSetup`] built
/// from this reaches a GUI toast verbatim (`StartError::Failed`), so the argv
/// (which carries the server IP and the upstream interface name) and the
/// child's stdout/stderr are logged at `warn` by the runner instead.
#[derive(Debug, Error)]
#[error("`{program}` (command {} of {total}) {failure}", .index + 1)]
pub struct RouteCommandError {
    /// The route it was to add.
    pub(crate) id: RouteId,
    pub(crate) program: String,
    /// Zero-based position in the phase's command list; `Display` shows it
    /// one-based.
    pub(crate) index: usize,
    pub(crate) total: usize,
    pub(crate) failure: CommandFailure,
}

impl RouteCommandError {
    /// Whether there was no interface of the TUN to add the route on.
    fn found_no_tun_interface(&self) -> bool {
        match self.id {
            RouteId::Split(_) => self.failure.is_missing_interface(),
            RouteId::ServerBypass => false,
        }
    }
}

/// How a single route command failed. `-1` is the exit code stand-in for a
/// child terminated by a signal (`ExitStatus::code() == None`).
#[derive(Debug, Error)]
pub(crate) enum CommandFailure {
    /// The program could not be started, so it changed nothing.
    #[cfg(any(target_os = "macos", test, feature = "test-utils"))]
    #[error("failed to start: {0}")]
    Spawn(std::io::Error),
    /// The program started, and its answer was lost: nothing says what became of the route.
    #[cfg(any(target_os = "macos", test, feature = "test-utils"))]
    #[error("gave no answer: {0}")]
    Unanswered(std::io::Error),
    #[cfg(any(target_os = "macos", test, feature = "test-utils"))]
    #[error("exited with code {0}")]
    Exit(i32),
    /// macOS `route(8)` exited 0 although the kernel refused the request. `reason` is the kernel's error text as
    /// `route` printed it, which holds no address.
    #[cfg(any(target_os = "macos", test, feature = "test-utils"))]
    #[error("reported: {reason}")]
    Refused { reason: String },
    /// Windows: the table already holds the route, and it may be another program's.
    #[cfg(target_os = "windows")]
    #[error("found the same route already there")]
    AlreadyThere,
    /// Windows: no interface has the route's LUID, or it does not carry the route's address family.
    #[cfg(any(target_os = "windows", test))]
    #[error("found no such network interface")]
    NoInterface,
    /// Windows: the route call failed for another reason.
    #[cfg(target_os = "windows")]
    #[error("failed: {0}")]
    Call(std::io::Error),
}

impl CommandFailure {
    /// Whether nothing says what became of the route.
    pub(crate) fn leaves_fate_unknown(&self) -> bool {
        match self {
            #[cfg(any(target_os = "macos", test, feature = "test-utils"))]
            Self::Spawn(_) => false,
            #[cfg(any(target_os = "macos", test, feature = "test-utils"))]
            Self::Unanswered(_) => true,
            #[cfg(any(target_os = "macos", test, feature = "test-utils"))]
            Self::Exit(_) => false,
            #[cfg(any(target_os = "macos", test, feature = "test-utils"))]
            Self::Refused { .. } => false,
            #[cfg(target_os = "windows")]
            Self::AlreadyThere => false,
            #[cfg(any(target_os = "windows", test))]
            Self::NoInterface => false,
            #[cfg(target_os = "windows")]
            Self::Call(_) => false,
        }
    }

    fn is_missing_interface(&self) -> bool {
        match self {
            #[cfg(any(target_os = "macos", test, feature = "test-utils"))]
            Self::Spawn(_) => false,
            #[cfg(any(target_os = "macos", test, feature = "test-utils"))]
            Self::Unanswered(_) => false,
            #[cfg(any(target_os = "macos", test, feature = "test-utils"))]
            Self::Exit(_) => false,
            #[cfg(any(target_os = "macos", test, feature = "test-utils"))]
            Self::Refused { .. } => false,
            #[cfg(target_os = "windows")]
            Self::AlreadyThere => false,
            #[cfg(any(target_os = "windows", test))]
            Self::NoInterface => true,
            #[cfg(target_os = "windows")]
            Self::Call(_) => false,
        }
    }
}

/// Errors surfaced by the `device` module: TUN lifecycle and platform
/// driver loading.
#[derive(Debug, Error)]
pub enum DeviceError {
    /// The cancel token of the open fired. Nothing is left open.
    #[error("the opening of the TUN device was cancelled")]
    Cancelled,
    #[error("TUN device open failed: {0}")]
    TunOpen(#[source] std::io::Error),
    #[error("invalid device config: {0}")]
    InvalidConfig(&'static str),
    #[error("wintun.dll not found (tried: {})", .tried.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", "))]
    WintunMissing { tried: Vec<PathBuf> },
    #[error("wintun.dll load failed at {}: {message}", .path.display())]
    WintunLoad { path: PathBuf, message: String },
    /// Windows: an adapter that has, or was created with, the name Hole asks
    /// for does not carry Hole's own adapter GUID, so another program made it
    /// (`crates/tun-engine/src/device/identity.rs`). `alias` is its name now.
    /// PII-free: names no filesystem path.
    #[error("another program's network adapter, '{alias}', has the name that Hole's adapter needs, or was made with it; close that program and connect again")]
    ForeignAdapter { alias: String },
    /// Windows: an adapter has the address that Hole's needs, so Hole's did not get it.
    #[error(transparent)]
    AddressConflict(#[from] AddressConflict),
    /// The device exists; its IPv6 address does not. `index` is `0` — the
    /// reserved sentinel — when no interface index could be derived at all.
    #[error("IPv6 address assignment failed on interface {index}: {message}")]
    Ipv6Assign { index: u32, message: String },
    /// Windows: the adapter was created and has gone away since, whoever removed it. The same build may succeed when it
    /// is made again. The source is the step that found it gone.
    #[error("the TUN adapter went away while it was being set up")]
    Lost(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// Windows: the adapter is there and has no IPv4. A program or a policy can turn it off for new adapters; and
    /// Windows takes it away first when it removes an adapter, which this cannot be told from.
    #[error("the TUN adapter got no IPv4 interface within {} seconds", crate::device::interface::INTERFACE_BOUND.as_secs())]
    NoIpv4,
}

/// The adapter that has an address Hole's adapter needs: another one, or Hole's own with another prefix. Names no server.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("the network adapter '{alias}' has the address {address}/{prefix_len}, and Hole's adapter needs {address}/{needed_prefix_len}; remove that address or that adapter, and connect again")]
pub struct AddressConflict {
    pub alias: String,
    pub address: IpAddr,
    pub prefix_len: u8,
    pub needed_prefix_len: u8,
}

/// Errors surfaced by the `engine` module.
#[derive(Debug, Error)]
pub enum EngineError {
    #[error("engine setup failed: {0}")]
    Setup(String),
}
