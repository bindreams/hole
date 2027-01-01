// What the app knows about the bridge, as the tray, its tooltip and the dashboard show it.

use crate::setup::BridgeInstallStatus;
use hole_bridge::disable_record::{DisabledBy, DisabledState};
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
    /// The bridge has left a request unanswered for [`ANSWER_BOUND`](crate::state::ANSWER_BOUND). What it told of last
    /// stands until it answers, this connection too.
    Silent(ConnectionState),
}

/// What the person is told to do when an Unblock did not reach the bridge. It is true only at the moment it was decided:
/// [`BridgeLink::remedy`](crate::state::BridgeLink::remedy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remedy {
    /// Restart the computer, which starts Hole's service, or lift the block by hand.
    Restart,
    /// As [`Restart`](Self::Restart), unless the person knows of a change of the service that is under way: Hole cannot
    /// tell.
    RestartUnlessChanging,
    /// Lift the block by hand: a restart does not start the service.
    ByHand,
    /// Wait until the change of the service has finished. A restart can end the process that is to restore the
    /// service's start type, which leaves the service disabled.
    WaitForChange,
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
    /// The connection that there is to end, as far as this account can tell.
    pub fn connection(self) -> ConnectionState {
        match self {
            BridgeState::Answered(connection) => connection,
            BridgeState::Unanswered(why) => why.connection(),
        }
    }

    /// Whether the bridge says that the proxy runs.
    pub fn running(self) -> bool {
        match self {
            BridgeState::Answered(connection) => connection.is_connected(),
            BridgeState::Unanswered(_) => false,
        }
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

    /// Whether the status line names this state even over the block of a connect that failed.
    pub fn is_named_over_a_failed_connect(self) -> bool {
        match self {
            BridgeState::Answered(_) => false,
            BridgeState::Unanswered(why) => why.is_named_over_a_failed_connect(),
        }
    }

    /// Whether the bridge fell silent while it disconnected, which it may never end.
    pub fn fell_silent_while_disconnecting(self) -> bool {
        match self {
            BridgeState::Answered(_) => false,
            BridgeState::Unanswered(why) => why.fell_silent_while_disconnecting(),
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
            BridgeState::Unanswered(NoAnswer::Silent(_)) => NO_ANSWER,
        }
    }
}

impl NoAnswer {
    /// The status line the tray and its tooltip show.
    pub fn status_text(self) -> &'static str {
        match self {
            NoAnswer::NoAccess => "No access to the bridge",
            NoAnswer::Unreachable(service) => service.status_text(),
            NoAnswer::Silent(_) => "Bridge not responding",
        }
    }

    fn connection(self) -> ConnectionState {
        match self {
            NoAnswer::NoAccess => ConnectionState::Stopped,
            NoAnswer::Unreachable(_) => ConnectionState::Stopped,
            NoAnswer::Silent(told) => told,
        }
    }

    fn is_named_over_a_failed_connect(self) -> bool {
        match self {
            NoAnswer::NoAccess => false,
            NoAnswer::Unreachable(_) => false,
            NoAnswer::Silent(_) => true,
        }
    }

    fn fell_silent_while_disconnecting(self) -> bool {
        match self {
            NoAnswer::NoAccess => false,
            NoAnswer::Unreachable(_) => false,
            NoAnswer::Silent(told) => match told {
                ConnectionState::Stopped => false,
                ConnectionState::Connecting => false,
                ConnectionState::Connected => false,
                ConnectionState::Disconnecting => true,
            },
        }
    }

    fn may_keep_a_block(self) -> bool {
        match self {
            // A lasting state of a computer that may work well. Connect offers to give the account access.
            NoAnswer::NoAccess => false,
            NoAnswer::Unreachable(service) => service.may_keep_a_block(),
            NoAnswer::Silent(_) => true,
        }
    }
}

impl ServiceState {
    /// The state from the two probes. An uninstall or a repair changes the start type before it stops the service, so a
    /// service that runs is asked about that too.
    pub fn asked(
        status: impl FnOnce() -> std::io::Result<BridgeInstallStatus>,
        start_type: impl FnOnce() -> std::io::Result<DisabledState>,
    ) -> ServiceState {
        use BridgeInstallStatus as S;
        Self::of(status().and_then(|status| match status {
            S::Running => Ok(match start_type()? {
                DisabledState::InChange => S::ChangeInProgress,
                // It works, whatever its start type says.
                DisabledState::By(_) | DisabledState::NotDisabled => S::Running,
            }),
            S::Installed | S::Disabled(_) | S::ChangeInProgress | S::NotInstalled => Ok(status),
        }))
    }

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
            // The block outlives the service.
            ServiceState::Managed(S::Installed) => true,
            // An update that broke off keeps the block on purpose.
            ServiceState::Managed(S::Disabled(DisabledBy::InterruptedChange)) => true,
            ServiceState::Managed(S::Disabled(DisabledBy::Elsewhere)) => true,
            ServiceState::Managed(S::ChangeInProgress) => true,
            ServiceState::Managed(S::Running) => true,
            ServiceState::Unmanaged => true,
            ServiceState::Unreadable => true,
        }
    }
}

impl Remedy {
    /// The remedy for a `service` in this state, and whether an update of this app is under way.
    pub fn of(update_under_way: bool, service: ServiceState) -> Remedy {
        use BridgeInstallStatus as S;
        match (update_under_way, service) {
            // The update changes the service, whatever state it is in by now.
            (true, _) => Remedy::WaitForChange,
            // There is nothing to start.
            (false, ServiceState::Managed(S::NotInstalled)) => Remedy::ByHand,
            (false, ServiceState::Managed(S::Installed)) => Remedy::Restart,
            // A disabled service is not started with the computer.
            (false, ServiceState::Managed(S::Disabled(DisabledBy::InterruptedChange))) => Remedy::ByHand,
            (false, ServiceState::Managed(S::Disabled(DisabledBy::Elsewhere))) => Remedy::ByHand,
            (false, ServiceState::Managed(S::ChangeInProgress)) => Remedy::WaitForChange,
            (false, ServiceState::Managed(S::Running)) => Remedy::Restart,
            (false, ServiceState::Unmanaged) => Remedy::Restart,
            (false, ServiceState::Unreadable) => Remedy::RestartUnlessChanging,
        }
    }
}

#[cfg(test)]
#[path = "bridge_state_tests.rs"]
mod bridge_state_tests;
