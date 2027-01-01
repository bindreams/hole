// What the app knows about the bridge, as the tray, its tooltip and the dashboard show it.

use crate::setup::BridgeInstallStatus;
use hole_bridge::disable_record::DisabledBy;
use hole_common::protocol::ConnectionState;

/// Said to an account that the bridge does not admit.
pub const PERMISSION_REQUIRED: &str = "Hole requires administrator permissions to use the VPN and change its settings.";

/// What the last tracked exchange with the bridge showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeState {
    /// The bridge answered with this state of its connection.
    Answered(ConnectionState),
    /// The bridge did not answer this account.
    Unanswered(NoAnswer),
}

/// Why the bridge did not answer, from the refusal or from the service manager asked at that moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoAnswer {
    /// The bridge refused the connection: this account is not admitted to it.
    NoAccess,
    /// The bridge could not be reached.
    Unreachable(ServiceState),
}

/// What is known of a bridge that could not be reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    /// The service manager's state of the bridge service, asked at that moment.
    Managed(BridgeInstallStatus),
    /// The bridge is no service (`HOLE_BRIDGE_SOCKET`), so nothing names its state.
    Unmanaged,
    /// The service manager could not be read, so nothing names the service's state.
    Unreadable,
}

impl BridgeState {
    /// The connection, as far as this account can tell.
    pub fn connection(self) -> ConnectionState {
        match self {
            BridgeState::Answered(connection) => connection,
            BridgeState::Unanswered(_) => ConnectionState::Stopped,
        }
    }

    /// Whether the proxy runs, as far as this account can tell.
    pub fn running(self) -> bool {
        self.connection().is_connected()
    }

    /// The status line the tray and its tooltip show when this app has no connect or disconnect of its own under way.
    pub fn status_text(self) -> &'static str {
        match self {
            BridgeState::Answered(ConnectionState::Stopped) => "Disconnected",
            BridgeState::Answered(ConnectionState::Connecting) => "Connecting...",
            BridgeState::Answered(ConnectionState::Connected) => "Connected",
            BridgeState::Answered(ConnectionState::Disconnecting) => "Disconnecting...",
            BridgeState::Unanswered(why) => why.status_text(),
        }
    }

    /// Whether a bridge in this state may keep a block on the network that it has never told this app of.
    pub fn may_keep_a_block(self) -> bool {
        match self {
            BridgeState::Answered(_) => false,
            BridgeState::Unanswered(why) => why.may_keep_a_block(),
        }
    }

    /// The text that names this state on the dashboard in place of "Disconnected", or `None` when the bridge
    /// answered and the connection state says it all.
    pub fn notice(self) -> Option<&'static str> {
        match self {
            BridgeState::Answered(_) => None,
            BridgeState::Unanswered(why) => Some(why.status_text()),
        }
    }

    /// Why the dashboard has no settings to show, while the bridge has not shown any.
    pub fn missing_settings_notice(self) -> &'static str {
        const NO_ANSWER: &str = "Hole's service isn't answering.";
        match self {
            // The settings are asked for right after this.
            BridgeState::Answered { .. } => NO_ANSWER,
            BridgeState::Unanswered(NoAnswer::NoAccess) => PERMISSION_REQUIRED,
            BridgeState::Unanswered(NoAnswer::Unreachable(_)) => NO_ANSWER,
        }
    }
}

impl NoAnswer {
    /// The status line the tray and its tooltip show.
    pub fn status_text(self) -> &'static str {
        match self {
            NoAnswer::NoAccess => "No access to the bridge",
            NoAnswer::Unreachable(service) => service.status_text(),
        }
    }

    fn may_keep_a_block(self) -> bool {
        match self {
            // The refusal comes at once: the bridge answers others.
            NoAnswer::NoAccess => false,
            NoAnswer::Unreachable(service) => service.may_keep_a_block(),
        }
    }
}

impl ServiceState {
    /// The state for what the service manager answered. A failed read is logged here.
    pub fn of(status: std::io::Result<BridgeInstallStatus>) -> ServiceState {
        match status {
            Ok(status) => ServiceState::Managed(status),
            Err(e) => {
                tracing::warn!(
                    error = &e as &dyn std::error::Error,
                    "could not read the bridge service's state from the service manager"
                );
                ServiceState::Unreadable
            }
        }
    }

    fn status_text(self) -> &'static str {
        use BridgeInstallStatus as S;
        match self {
            ServiceState::Managed(S::NotInstalled) => "Bridge not installed",
            ServiceState::Managed(S::Installed) => "Bridge stopped",
            ServiceState::Managed(S::Disabled(DisabledBy::InterruptedChange)) => "Bridge needs repair",
            ServiceState::Managed(S::Disabled(DisabledBy::Elsewhere)) => "Bridge disabled",
            ServiceState::Managed(S::ChangeInProgress) => "Bridge being changed",
            // The service runs, but its socket did not answer: it is starting, or it is stuck.
            ServiceState::Managed(S::Running) => "Bridge not responding",
            // Nothing says whether the process runs.
            ServiceState::Unmanaged => "Bridge not responding",
            ServiceState::Unreadable => "Bridge not responding",
        }
    }

    fn may_keep_a_block(self) -> bool {
        use BridgeInstallStatus as S;
        match self {
            ServiceState::Managed(S::NotInstalled) => false,
            ServiceState::Managed(S::Installed) => false,
            ServiceState::Managed(S::Disabled(DisabledBy::InterruptedChange)) => false,
            ServiceState::Managed(S::Disabled(DisabledBy::Elsewhere)) => false,
            ServiceState::Managed(S::ChangeInProgress) => false,
            ServiceState::Managed(S::Running) => true,
            ServiceState::Unmanaged => true,
            ServiceState::Unreadable => true,
        }
    }
}

#[cfg(test)]
#[path = "bridge_state_tests.rs"]
mod bridge_state_tests;
