//! Error types for tun-engine submodules.

use std::path::PathBuf;

use thiserror::Error;

use crate::gateway::GatewayError;
use crate::routing::RouteId;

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
    #[error("{}", state_unreadable(&path.display()))]
    StateUnreadable { path: PathBuf },
    /// macOS: another program replaced the pf rules while Hole read them. The same call may succeed when it is made
    /// again; the caller that can be cancelled is the one that repeats it.
    #[error("another program changed the firewall rules while Hole read them")]
    RulesChanged,
    /// The TUN device closed before an install began: no route command ran.
    #[error("Hole's network adapter closed before its routes could be installed")]
    TunClosed,
    /// Windows found no interface to add a split route on: the TUN has gone since it was opened, or its IPv6 has.
    #[error("Hole's network adapter went away while its routes were being added")]
    TunLost,
    #[error(transparent)]
    LeftoverRoutes(#[from] LeftoverRoutes),
    #[error(transparent)]
    Ipv6Off(#[from] Ipv6Off),
    /// The route record could not be written. A route change that it was to record did not run, and after a delete that
    /// it was to record no further one did. `Display` shows the source's kind only: its text can name a path
    /// (`tempfile`'s does), and this reaches a toast.
    #[error("the route record could not be written ({})", .0.kind())]
    RecordNotWritten(#[source] std::io::Error),
}

/// Why a full tunnel cannot go up on a computer where IPv6 is off. `disabled_components` is the value of the registry's
/// `DisabledComponents`, which Windows applies when it starts. Where `server_needs_ipv6`, a computer with IPv6 off
/// could not send to the server, so turning it off is no remedy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Ipv6Off {
    /// Windows: it is off on network adapters, Hole's among them, and on for tunnel adapters.
    #[error(
        "IPv6 is off on network adapters but not on tunnel adapters (DisabledComponents is {disabled_components:#X})"
    )]
    OnAdapters {
        disabled_components: u32,
        server_needs_ipv6: bool,
    },
    /// Windows: no network adapter has it, and `DisabledComponents` (`None`: not set) does not explain which interfaces
    /// have it.
    #[error(
        "no network adapter has IPv6, and DisabledComponents ({}) does not explain which interfaces have it",
        dword(.disabled_components)
    )]
    Unexplained {
        disabled_components: Option<u32>,
        server_needs_ipv6: bool,
    },
    /// Windows: `DisabledComponents` turns it off everywhere, but that is not in effect before the next restart.
    #[error("DisabledComponents ({disabled_components:#X}) was changed since Windows started")]
    PendingRestart {
        disabled_components: u32,
        server_needs_ipv6: bool,
    },
    /// The server's address is an IPv6 one that no route leads to, and no network adapter has IPv6.
    #[error("the server has an IPv6 address, and no network adapter has IPv6 ({setting})")]
    ServerNeedsIt { setting: Ipv6Setting },
}

/// The system's own switch for IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6Setting {
    /// Windows: the value of `DisabledComponents`; `None`: not set.
    DisabledComponents(Option<u32>),
    /// macOS has none: its kernel has IPv6 or has not.
    NoSetting,
}

impl std::fmt::Display for Ipv6Setting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DisabledComponents(value) => write!(f, "DisabledComponents is {}", dword(value)),
            Self::NoSetting => f.write_str("the kernel has none"),
        }
    }
}

fn dword(value: &Option<u32>) -> String {
    match value {
        Some(value) => format!("{value:#X}"),
        None => "not set".to_owned(),
    }
}

/// Routes an earlier session left that are not confirmed gone. They stay recorded, and the next start tries again.
#[derive(Debug, Error)]
#[error("routes an earlier session left could not be confirmed deleted: {routes:?}")]
pub struct LeftoverRoutes {
    pub routes: Vec<RouteId>,
}

fn state_unreadable(record: &dyn std::fmt::Display) -> String {
    format!("the route record {record} cannot be read; it is left as it is, and no route is installed over it")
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
            RoutingError::TunLost => self.to_string(),
            RoutingError::LeftoverRoutes(_) => self.to_string(),
            RoutingError::Ipv6Off(_) => self.to_string(),
            RoutingError::RecordNotWritten(_) => self.to_string(),
            RoutingError::StateUnreadable { .. } => state_unreadable(&crate::routing::state::STATE_FILE_NAME),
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
            SetupFailure::Command(e) if e.lost_the_tun() => RoutingError::TunLost,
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
    /// Whether the TUN was not there to add the route on.
    fn lost_the_tun(&self) -> bool {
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
    /// The device exists; its IPv6 address does not. `index` is `0` — the
    /// reserved sentinel — when no interface index could be derived at all.
    #[error("IPv6 address assignment failed on interface {index}: {message}")]
    Ipv6Assign { index: u32, message: String },
}

/// Errors surfaced by the `engine` module.
#[derive(Debug, Error)]
pub enum EngineError {
    #[error("engine setup failed: {0}")]
    Setup(String),
}
