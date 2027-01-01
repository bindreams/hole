//! How a connect or a disconnect the person asked for has ended.

use crate::asked::Asked;
use crate::state::BridgeLink;
use serde::Serialize;

/// Result of a `set_proxy_enabled` call, distinguishing an ordinary
/// state transition from a user-initiated cancellation of a Start.
/// The frontend maps these variants to its own state machine (see
/// `ui/connection-state.ts`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ToggleOutcome {
    /// Proxy is now running.
    Running,
    /// Proxy is now stopped.
    Stopped,
    /// The request was taken back: a Connect by a Cancel, a Disconnect, an Unblock or an Exit, and either of them when
    /// the app was going already. The proxy is stopped, or what took the request back stops it.
    Cancelled,
    /// Proxy is now stopped, and the Disconnect could not undo everything: the text says what is left.
    Incomplete(String),
    /// Proxy is now running, and the bridge could not save that it is wanted: the text says so.
    Unrecorded(String),
}

/// Why a connect or a disconnect failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToggleFailure {
    /// What the person is told.
    pub message: String,
    /// The snapshot's [`seq`](crate::state::ProxySnapshot::seq) when the app came to know of the failure. The dashboard
    /// compares it with what it is told on other channels, which may arrive in any order: a Disconnect or an Unblock
    /// with a higher one came after the failure.
    pub state_seq: u64,
}

impl ToggleFailure {
    /// The failure of `asked`, which is not under way any more.
    pub fn of(asked: &mut Asked, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            state_seq: asked.settle(),
        }
    }

    /// A failure the app has come to know of just now.
    pub fn now(link: &BridgeLink, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            state_seq: link.cell().snapshot().seq,
        }
    }
}
