//! Error types for tun-engine submodules.

use std::path::PathBuf;

use thiserror::Error;

use crate::gateway::GatewayError;

/// Errors surfaced by the `routing` module: gateway discovery and route
/// table manipulation.
#[derive(Debug, Error)]
pub enum RoutingError {
    /// Gateway failure; log it as an error value, so its `source()` chain is rendered.
    #[error("gateway detection failed: {0}")]
    Gateway(#[source] GatewayError),
    #[error("route setup failed: {0}")]
    RouteSetup(String),
    /// An IPv6 split refused on a Windows host whose `DisabledComponents` is set to turn IPv6 off on native interfaces
    /// only ([`Ipv6Uplink::NativeOff`](crate::Ipv6Uplink::NativeOff)): with that setting Hole's adapter has no IPv6,
    /// and a tunnel interface can carry it out, so the start fails closed.
    #[error(
        "IPv6 split refused on a host whose DisabledComponents (0x{disabled_components:X}) is set to turn IPv6 off on \
         native interfaces only"
    )]
    Ipv6NativeOff {
        disabled_components: u32,
        #[source]
        source: RouteCommandError,
    },
    /// An IPv6 split refused on a Windows host where only loopback has IPv6 and `DisabledComponents` is not set to turn
    /// it off everywhere ([`Ipv6Uplink::LoopbackOnly`](crate::Ipv6Uplink::LoopbackOnly)).
    #[error(
        "IPv6 split refused on a host where only loopback has IPv6 and DisabledComponents, {}, does not turn it off \
         everywhere",
        disabled_components_text(*disabled_components)
    )]
    Ipv6LoopbackOnly {
        disabled_components: Option<u32>,
        #[source]
        source: RouteCommandError,
    },
    /// The route record is newer than this release, corrupt, or its read fails.
    /// It may name routes an earlier run left behind, so nothing is installed
    /// over it and it is left as it is. `Display` names the path: it is for
    /// the log, not a toast; use [`RoutingError::redacted`] for a toast.
    #[error("{}", state_unreadable(&path.display()))]
    StateUnreadable { path: PathBuf },
}

fn state_unreadable(record: &dyn std::fmt::Display) -> String {
    format!("the route record {record} cannot be read; it is left as it is, and no route is installed over it")
}

/// `DisabledComponents` as a message names it: its value, or "not set".
fn disabled_components_text(value: Option<u32>) -> String {
    match value {
        Some(value) => format!("0x{value:X}"),
        None => "not set".to_owned(),
    }
}

impl RoutingError {
    /// The text for a toast: `Display`, with the record named by its file name
    /// instead of its path, and the IPv6 setting errors told as what to change.
    /// One exhaustive match, so a new variant must choose.
    ///
    /// `RouteSetup` and `Gateway` text is built path-free at its sources: a
    /// write failure names the `io::ErrorKind` only (`state_op_failed`), and
    /// the full error is logged.
    pub fn redacted(&self) -> String {
        match self {
            RoutingError::Gateway(_) => self.to_string(),
            RoutingError::RouteSetup(_) => self.to_string(),
            RoutingError::Ipv6NativeOff {
                disabled_components, ..
            } => format!(
                "Windows is set to turn IPv6 off on network adapters but not on tunnel adapters (DisabledComponents is \
                 0x{disabled_components:X} in HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters). With \
                 that setting Hole's adapter cannot carry IPv6, and a tunnel adapter outside Hole can. Set \
                 DisabledComponents to 0xFF to turn IPv6 off everywhere, or delete it, then restart Windows: Windows \
                 applies the setting only when it starts."
            ),
            RoutingError::Ipv6LoopbackOnly {
                disabled_components, ..
            } => format!(
                "IPv6 is not available on any network adapter, but Windows is not set to turn IPv6 off everywhere \
                 (DisabledComponents is {}). If you changed this setting, restart Windows. Otherwise set \
                 DisabledComponents to 0xFF in HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters and \
                 restart, or turn IPv6 back on for your network adapter.",
                disabled_components_text(*disabled_components)
            ),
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
    /// Only the kind: an `io::Error`'s text can name a path (`tempfile`'s does),
    /// and this reaches a toast. The full error is logged where the write failed.
    #[error("the route record could not be written ({kind})")]
    Io { kind: std::io::ErrorKind },
    /// Newer, corrupt, or its read fails: refused, not replaced. Carries the
    /// path for the log; `Display` omits it.
    #[error("the route record cannot be read")]
    RecordUnreadable { path: PathBuf },
}

/// Why `setup_routes` stopped.
#[derive(Debug, Error)]
pub(crate) enum SetupFailure {
    /// The add of route `id` failed.
    #[error("{error}")]
    Command {
        id: crate::routing::RouteId,
        #[source]
        error: RouteCommandError,
    },
    /// The record of the next command could not be written, so it did not run.
    #[error("{0}")]
    Checkpoint(#[source] CheckpointFailure),
}

impl SetupFailure {
    /// The error of an install through an uplink whose IPv6 is `uplink`: a failed add as
    /// [`RouteId::add_failure`](crate::routing::RouteId::add_failure) names it.
    pub(crate) fn into_routing_error(self, uplink: crate::Ipv6Uplink) -> RoutingError {
        match self {
            SetupFailure::Command { id, error } => id.add_failure(uplink, error),
            SetupFailure::Checkpoint(e @ CheckpointFailure::Io { .. }) => RoutingError::RouteSetup(e.to_string()),
            SetupFailure::Checkpoint(CheckpointFailure::RecordUnreadable { path }) => {
                RoutingError::StateUnreadable { path }
            }
        }
    }
}

/// A route command that did not succeed: the spawn failed, the child exited
/// non-zero, or the OS refused the call. Only the FATAL (install) phase
/// produces one — best-effort cleanup has no error channel at all. See
/// `routing`'s "Execution" section.
///
/// `Display` is PII-free by construction — program name (`route` / `IP
/// Helper`), position within the phase, exit code or OS status. A
/// [`RoutingError::RouteSetup`] built from this reaches a GUI toast verbatim
/// (`StartError::Failed`), so the route (which carries the server IP and the
/// upstream interface) and the child's stdout/stderr are logged at `warn` by
/// the runner instead.
#[derive(Debug, Error)]
#[error("`{program}` (command {} of {total}) {failure}", .index + 1)]
pub struct RouteCommandError {
    pub(crate) program: String,
    /// Zero-based position in the phase's command list; `Display` shows it
    /// one-based.
    pub(crate) index: usize,
    pub(crate) total: usize,
    pub(crate) failure: CommandFailure,
}

/// How a single route command failed. `-1` is the exit code stand-in for a
/// child terminated by a signal (`ExitStatus::code() == None`).
#[derive(Debug, Error)]
pub(crate) enum CommandFailure {
    /// macOS: `route(8)` could not be started.
    #[cfg(any(target_os = "macos", test))]
    #[error("failed to start: {0}")]
    Spawn(std::io::Error),
    /// macOS: `route(8)` ran and did not confirm.
    #[cfg(any(target_os = "macos", test))]
    #[error("exited with code {0}")]
    Exit(i32),
    /// Windows: IP Helper refused the call, with this status.
    #[cfg(target_os = "windows")]
    #[error("was refused: {0}")]
    Refused(std::io::Error),
}

impl CommandFailure {
    /// Whether the OS answered, so a failed add's fate is known: the route did not go in. A command that never ran
    /// leaves it unknown.
    pub(crate) fn answered(&self) -> bool {
        match self {
            #[cfg(any(target_os = "macos", test))]
            CommandFailure::Spawn(_) => false,
            #[cfg(any(target_os = "macos", test))]
            CommandFailure::Exit(_) => true,
            #[cfg(target_os = "windows")]
            CommandFailure::Refused(_) => true,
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
    /// A pre-existing adapter named `alias` does not carry Hole's own
    /// adapter GUID — it belongs to something else (most often a build of
    /// Hole itself that crashed before it could tear the adapter down; see
    /// `crates/tun-engine/src/device/identity.rs`). PII-free and
    /// actionable: names no filesystem path, and points at the escape.
    #[error("an existing '{alias}' adapter does not belong to Hole; run scripts/network-reset.py to remove it")]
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
