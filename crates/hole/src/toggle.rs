//! How a connect or a disconnect the person asked for has ended.

/// How it ended, or what the person is told of its failure.
pub type ToggleResult = Result<ToggleOutcome, String>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToggleOutcome {
    /// Proxy is now running.
    Running,
    /// Proxy is now stopped.
    Stopped,
    /// The request was taken back: a Connect by a Disconnect, an Unblock or an Exit, and either of them when the app was
    /// going already. What took a Connect back stops the proxy. Or a Disconnect found nothing to stop besides the Connects
    /// it took back, at a bridge that refuses this account.
    Cancelled,
    /// Proxy is now stopped, and the Disconnect could not undo everything: the text says what is left.
    Incomplete(String),
    /// Proxy is now running, and the bridge could not save that it is wanted: the text says so.
    Unrecorded(String),
}
