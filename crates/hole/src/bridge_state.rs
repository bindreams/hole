// What the app knows about the bridge, as the tray, its tooltip and the dashboard show it.

use crate::setup::BridgeInstallStatus;
use hole_bridge::disable_record::DisabledBy;
use hole_bridge::public_status::{PublicBlock, PublicStatus};
use hole_common::protocol::ConnectionState;

/// Said to an account that the bridge does not admit.
pub const PERMISSION_REQUIRED: &str = "Hole requires administrator permissions to use the VPN and change its settings.";

/// What the last tracked exchange with the bridge showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeState {
    /// The bridge answered with this state of its connection.
    Answered(ConnectionState),
    /// The bridge answered with this state of its connection, and refuses this account: it answered an administrator, or
    /// a request from before the refusal.
    AnsweredWhileRefused(ConnectionState),
    /// The bridge did not answer this account.
    Unanswered(NoAnswer),
}

/// Why the bridge did not answer, from the refusal or from the service manager asked at that moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoAnswer {
    /// What the bridge does now is for the next Status to tell: the app has just started, or the bridge is back after it
    /// could not be reached, refused this account or left open what became of a Connect or a Disconnect. Holds the
    /// connection that was shown before, whose end is still to be told.
    NotYet(ConnectionState),
    /// The bridge refused the connection: this account is not admitted to it. Holds what there was to read of what the
    /// service publishes for every account.
    NoAccess(PublicReading),
    /// The bridge could not be reached.
    Unreachable(ServiceState),
    /// The bridge has left a request unanswered for [`ANSWER_BOUND`](crate::state::ANSWER_BOUND). Holds the connection it
    /// last told of, which stands until it answers.
    Silent(ConnectionState),
}

/// What a reading of the service's public status told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicReading {
    /// What the service publishes now.
    Current(PublicStatus),
    /// Nothing current is published. A computer can stay so and work well.
    NothingCurrent,
    /// Only a status from before an answer of the bridge: something has changed there since.
    OnlyOld,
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
    /// The connection as the bridge tells of it now, in an answer or in its public status.
    pub fn known_connection(self) -> Option<ConnectionState> {
        match self {
            BridgeState::Answered(connection) => Some(connection),
            BridgeState::AnsweredWhileRefused(connection) => Some(connection),
            BridgeState::Unanswered(NoAnswer::NotYet(_)) => None,
            BridgeState::Unanswered(NoAnswer::NoAccess(reading)) => reading.connection(),
            BridgeState::Unanswered(NoAnswer::Unreachable(_)) => None,
            BridgeState::Unanswered(NoAnswer::Silent(_)) => None,
        }
    }

    /// The block that the bridge's public status tells of now.
    pub fn published_block(self) -> Option<PublicBlock> {
        match self {
            BridgeState::Answered(_) => None,
            BridgeState::AnsweredWhileRefused(_) => None,
            BridgeState::Unanswered(NoAnswer::NotYet(_)) => None,
            BridgeState::Unanswered(NoAnswer::NoAccess(reading)) => reading.block(),
            BridgeState::Unanswered(NoAnswer::Unreachable(_)) => None,
            BridgeState::Unanswered(NoAnswer::Silent(_)) => None,
        }
    }

    /// This state once every block is released. What was published before that no longer holds.
    pub fn once_unblocked(self) -> Self {
        match self {
            BridgeState::Unanswered(NoAnswer::NoAccess(reading)) => {
                BridgeState::Unanswered(NoAnswer::NoAccess(reading.once_unblocked()))
            }
            other => other,
        }
    }

    /// The connection that there is to end, as far as this account can tell.
    pub fn connection(self) -> ConnectionState {
        match self {
            BridgeState::Unanswered(NoAnswer::NotYet(_)) => ConnectionState::Stopped,
            other => other.known_connection().unwrap_or(other.untold_end()),
        }
    }

    /// The connection that this app has shown, or would still show if the bridge answered, and whose end it has not.
    /// The end of a published one is not told of: nobody tells this account why it ended.
    pub fn untold_end(self) -> ConnectionState {
        match self {
            BridgeState::Answered(connection) => connection,
            BridgeState::AnsweredWhileRefused(connection) => connection,
            BridgeState::Unanswered(NoAnswer::NotYet(before)) => before,
            BridgeState::Unanswered(NoAnswer::NoAccess(_)) => ConnectionState::Stopped,
            BridgeState::Unanswered(NoAnswer::Unreachable(_)) => ConnectionState::Stopped,
            BridgeState::Unanswered(NoAnswer::Silent(told)) => told,
        }
    }

    /// This state once the bridge has answered something that says nothing of its connection, be it to a Status
    /// (`to_a_status`). `told` is the connection that it last told of, which may be another by now unless
    /// `is_told_current`.
    pub fn once_heard(self, told: Option<ConnectionState>, is_told_current: bool, to_a_status: bool) -> Self {
        match (self, told) {
            // What is published goes on holding.
            (BridgeState::Unanswered(NoAnswer::NoAccess(reading)), _) if !to_a_status && reading.is_current() => self,
            _ if !is_told_current => BridgeState::Unanswered(NoAnswer::NotYet(self.untold_end())),
            (BridgeState::Answered(_), _) => self,
            (BridgeState::AnsweredWhileRefused(_), _) => self,
            (BridgeState::Unanswered(_), Some(connection)) => BridgeState::Answered(connection),
            (BridgeState::Unanswered(_), None) if to_a_status => BridgeState::Answered(ConnectionState::Stopped),
            // The answer to the Status is still to come.
            (BridgeState::Unanswered(_), None) => BridgeState::Unanswered(NoAnswer::NotYet(self.untold_end())),
        }
    }

    /// This state, now that it is known whether the bridge refuses this account.
    pub fn for_an_account(self, is_refused: bool) -> Self {
        match self {
            BridgeState::Answered(connection) if is_refused => BridgeState::AnsweredWhileRefused(connection),
            BridgeState::Answered(_) => self,
            BridgeState::AnsweredWhileRefused(_) if is_refused => self,
            BridgeState::AnsweredWhileRefused(connection) => BridgeState::Answered(connection),
            BridgeState::Unanswered(_) => self,
        }
    }

    /// Whether the bridge answers this account.
    pub fn answers_this_account(self) -> bool {
        match self {
            BridgeState::Answered(_) => true,
            BridgeState::AnsweredWhileRefused(_) => false,
            BridgeState::Unanswered(_) => false,
        }
    }

    /// Whether this is an answer of the bridge, or what it published, and stays when this account is refused again and
    /// only something older can be read.
    pub fn stays_over_an_old_publication(self) -> bool {
        match self {
            BridgeState::Answered(_) => true,
            BridgeState::AnsweredWhileRefused(_) => true,
            BridgeState::Unanswered(NoAnswer::NotYet(_)) => false,
            BridgeState::Unanswered(NoAnswer::NoAccess(reading)) => reading.is_current(),
            BridgeState::Unanswered(NoAnswer::Unreachable(_)) => false,
            BridgeState::Unanswered(NoAnswer::Silent(_)) => false,
        }
    }

    pub fn is_silent(self) -> bool {
        match self {
            BridgeState::Answered(_) => false,
            BridgeState::AnsweredWhileRefused(_) => false,
            BridgeState::Unanswered(NoAnswer::NotYet(_)) => false,
            BridgeState::Unanswered(NoAnswer::NoAccess(_)) => false,
            BridgeState::Unanswered(NoAnswer::Unreachable(_)) => false,
            BridgeState::Unanswered(NoAnswer::Silent(_)) => true,
        }
    }

    /// Whether the bridge says that the proxy runs.
    pub fn running(self) -> bool {
        self.known_connection().is_some_and(ConnectionState::is_connected)
    }

    /// The status line the tray and its tooltip show when this app has no connect or disconnect of its own under way.
    pub fn status_text(self) -> &'static str {
        match self {
            BridgeState::Answered(connection) => connection_text(connection),
            BridgeState::AnsweredWhileRefused(connection) => connection_text(connection),
            BridgeState::Unanswered(why) => why.status_text(),
        }
    }

    /// Whether a bridge in this state may keep a block on the network that it has never told this app of.
    pub fn may_keep_a_block(self) -> bool {
        match self {
            // What it has answered so far said nothing of a block.
            BridgeState::Answered(_) => true,
            BridgeState::AnsweredWhileRefused(_) => true,
            BridgeState::Unanswered(why) => why.may_keep_a_block(),
        }
    }

    /// Whether a bridge in this state shows no connection, and can be asked to end one that it may have.
    pub fn may_keep_a_connection(self) -> bool {
        match self {
            BridgeState::Answered(connection) => connection == ConnectionState::Stopped,
            BridgeState::AnsweredWhileRefused(connection) => connection == ConnectionState::Stopped,
            BridgeState::Unanswered(NoAnswer::NotYet(_)) => true,
            BridgeState::Unanswered(NoAnswer::NoAccess(_)) => false,
            BridgeState::Unanswered(NoAnswer::Unreachable(_)) => false,
            BridgeState::Unanswered(NoAnswer::Silent(told)) => told == ConnectionState::Stopped,
        }
    }

    /// Whether the status line names this state even over the block of a connect that failed.
    pub fn is_named_over_a_failed_connect(self) -> bool {
        match self {
            BridgeState::Answered(_) => false,
            BridgeState::AnsweredWhileRefused(_) => false,
            BridgeState::Unanswered(why) => why.is_named_over_a_failed_connect(),
        }
    }

    /// Whether the bridge fell silent while it disconnected, which it may never end.
    pub fn fell_silent_while_disconnecting(self) -> bool {
        match self {
            BridgeState::Answered(_) => false,
            BridgeState::AnsweredWhileRefused(_) => false,
            BridgeState::Unanswered(why) => why.fell_silent_while_disconnecting(),
        }
    }

    /// The text that names this state on the dashboard in place of "Disconnected", or `None` when the connection is
    /// known and its state says it all.
    pub fn notice(self) -> Option<&'static str> {
        match self {
            BridgeState::Answered(_) => None,
            BridgeState::AnsweredWhileRefused(_) => None,
            BridgeState::Unanswered(NoAnswer::NoAccess(reading)) if reading.is_current() => None,
            BridgeState::Unanswered(why) => Some(why.status_text()),
        }
    }

    /// Why the dashboard has no settings to show, while the bridge has not shown any.
    pub fn missing_settings_notice(self) -> &'static str {
        const NO_ANSWER: &str = "Hole's service isn't answering.";
        match self {
            // The settings are asked for right after this.
            BridgeState::Answered { .. } => NO_ANSWER,
            BridgeState::AnsweredWhileRefused(_) => PERMISSION_REQUIRED,
            BridgeState::Unanswered(why @ NoAnswer::NotYet(_)) => why.status_text(),
            BridgeState::Unanswered(NoAnswer::NoAccess(_)) => PERMISSION_REQUIRED,
            BridgeState::Unanswered(NoAnswer::Unreachable(_)) => NO_ANSWER,
            BridgeState::Unanswered(NoAnswer::Silent(_)) => NO_ANSWER,
        }
    }
}

fn connection_text(connection: ConnectionState) -> &'static str {
    match connection {
        ConnectionState::Stopped => "Disconnected",
        ConnectionState::Connecting => "Connecting...",
        ConnectionState::Reconnecting => "Reconnecting...",
        ConnectionState::Connected => "Connected",
        ConnectionState::Disconnecting => "Disconnecting...",
    }
}

impl NoAnswer {
    /// The status line the tray and its tooltip show.
    pub fn status_text(self) -> &'static str {
        match self {
            NoAnswer::NotYet(_) => "Checking status...",
            NoAnswer::NoAccess(reading) => reading.status_text(),
            NoAnswer::Unreachable(service) => service.status_text(),
            NoAnswer::Silent(_) => "Bridge not responding",
        }
    }

    fn is_named_over_a_failed_connect(self) -> bool {
        match self {
            NoAnswer::NotYet(_) => false,
            NoAnswer::NoAccess(_) => true,
            NoAnswer::Unreachable(_) => true,
            NoAnswer::Silent(_) => true,
        }
    }

    fn fell_silent_while_disconnecting(self) -> bool {
        match self {
            NoAnswer::NotYet(_) => false,
            NoAnswer::NoAccess(_) => false,
            NoAnswer::Unreachable(_) => false,
            NoAnswer::Silent(told) => match told {
                ConnectionState::Stopped => false,
                ConnectionState::Connecting => false,
                ConnectionState::Reconnecting => false,
                ConnectionState::Connected => false,
                ConnectionState::Disconnecting => true,
            },
        }
    }

    fn may_keep_a_block(self) -> bool {
        match self {
            NoAnswer::NotYet(_) => true,
            NoAnswer::NoAccess(reading) => reading.may_keep_a_block(),
            NoAnswer::Unreachable(service) => service.may_keep_a_block(),
            NoAnswer::Silent(_) => true,
        }
    }
}

impl PublicReading {
    fn is_current(self) -> bool {
        match self {
            PublicReading::Current(_) => true,
            PublicReading::NothingCurrent => false,
            PublicReading::OnlyOld => false,
        }
    }

    fn connection(self) -> Option<ConnectionState> {
        match self {
            PublicReading::Current(status) => Some(status.connection.into()),
            PublicReading::NothingCurrent => None,
            PublicReading::OnlyOld => None,
        }
    }

    fn block(self) -> Option<PublicBlock> {
        match self {
            PublicReading::Current(status) => Some(status.block),
            PublicReading::NothingCurrent => None,
            PublicReading::OnlyOld => None,
        }
    }

    fn once_unblocked(self) -> Self {
        match self {
            PublicReading::Current(status) => PublicReading::Current(PublicStatus {
                block: PublicBlock::Off,
                ..status
            }),
            PublicReading::NothingCurrent => self,
            PublicReading::OnlyOld => self,
        }
    }

    fn status_text(self) -> &'static str {
        match self {
            PublicReading::Current(status) => connection_text(status.connection.into()),
            PublicReading::NothingCurrent => "No access to the bridge",
            PublicReading::OnlyOld => "No access to the bridge",
        }
    }

    /// Whether there may be a block that neither this nor the bridge has told of.
    fn may_keep_a_block(self) -> bool {
        match self {
            // It tells of the block itself.
            PublicReading::Current(_) => false,
            // A lasting state of a computer that may work well. Connect offers to give the account access.
            PublicReading::NothingCurrent => false,
            PublicReading::OnlyOld => true,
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

#[cfg(test)]
#[path = "bridge_state_tests.rs"]
mod bridge_state_tests;
