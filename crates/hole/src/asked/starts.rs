//! Whether the app may still start the service. Each start is claimed under the registry's lock right before it is asked
//! for. So either an Exit knows of it, and sends a Stop after it, or it is not asked for.

use super::*;

/// The starts that the app is asking for. Each is cancelled when that is over.
#[derive(Debug, Default)]
pub(super) struct ClaimedStarts(Vec<CancellationToken>);

impl ClaimedStarts {
    fn open(&mut self) -> &mut Vec<CancellationToken> {
        self.0.retain(|start| !start.is_cancelled());
        &mut self.0
    }
}

/// What becomes of a request's right to start the service once an Exit has begun.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DuringExit {
    /// The request keeps it: the Exit waits for the request, and sends its Stop again after the start.
    Kept,
    Lost,
    /// The request is the Stop of the Exit.
    Own,
}

impl DuringExit {
    /// For a request that is not the Stop of an Exit.
    fn of(request: &BridgeRequest) -> Self {
        match request {
            // An Exit takes it back.
            BridgeRequest::Start { .. } => Self::Lost,
            // Of a Disconnect, which is left to the Exit.
            BridgeRequest::Stop { .. } => Self::Lost,
            BridgeRequest::Unblock { .. } => Self::Kept,
            BridgeRequest::LockdownOn { .. } => Self::Kept,
            BridgeRequest::LockdownOff => Self::Kept,
            BridgeRequest::ChangeSettings(_) => Self::Kept,
            BridgeRequest::ApplyUpdate { .. } => Self::Kept,
            // An Exit waits for none of these.
            BridgeRequest::TestServer { .. } => Self::Lost,
            BridgeRequest::Status => Self::Lost,
            BridgeRequest::Metrics => Self::Lost,
            BridgeRequest::Diagnostics => Self::Lost,
            BridgeRequest::GetSettings => Self::Lost,
            BridgeRequest::RefreshAccess => Self::Lost,
        }
    }
}

impl Phase {
    /// Whether a start may be asked for. An Exit under way takes note of it.
    fn grants_start(&mut self, during_exit: DuringExit) -> bool {
        match self {
            Self::Taking => true,
            Self::Exiting { stop_owed, .. } => match during_exit {
                DuringExit::Kept => {
                    *stop_owed = true;
                    true
                }
                DuringExit::Lost => false,
                DuringExit::Own => true,
            },
            // Its successor serves the same person.
            Self::Relaunching => true,
            Self::Gone => false,
        }
    }
}

/// The right of one request to start the service, until it is [claimed](Self::claim).
#[derive(Debug, Clone)]
pub struct Starts {
    asks: Asks,
    during_exit: DuringExit,
    /// Cancelled when the request is taken back. `None` if it cannot be.
    withdrawn: Option<CancellationToken>,
}

/// A start is being asked for. Dropped, that is over.
#[derive(Debug)]
#[must_use = "dropped, it lets a Stop go on"]
pub(crate) struct StartClaim(CancellationToken);

impl Asks {
    /// For a `request` that the person cannot take back by itself.
    pub fn starts(&self, request: &BridgeRequest) -> Starts {
        self.starts_as(DuringExit::of(request))
    }

    /// For the Stop of an Exit.
    pub(crate) fn starts_of_the_exit(&self) -> Starts {
        self.starts_as(DuringExit::Own)
    }

    fn starts_as(&self, during_exit: DuringExit) -> Starts {
        Starts {
            asks: self.clone(),
            during_exit,
            withdrawn: None,
        }
    }

    /// Returns once each start that is claimed by now is over.
    pub(crate) async fn claimed_starts_over(&self) {
        let claimed = Earlier(self.registry().starts.open().clone());
        claimed.over().await;
    }
}

impl Asked {
    pub(crate) fn starts(&self) -> Starts {
        let hold = &self.ticket.hold;
        Starts {
            withdrawn: Some(hold.withdrawn.clone()),
            ..hold.asks.starts(&self.request())
        }
    }
}

impl Starts {
    /// Call it right before a start is asked for, and keep the claim until that is over. `None` if the request was taken
    /// back, or an Exit has ended its right.
    pub(crate) fn claim(&self) -> Option<StartClaim> {
        self.asks.change(|registry| {
            let is_withdrawn = self.withdrawn.as_ref().is_some_and(CancellationToken::is_cancelled);
            if is_withdrawn || !registry.phase.grants_start(self.during_exit) {
                return None;
            }
            let over = click_token();
            registry.starts.open().push(over.clone());
            Some(StartClaim(over))
        })
    }
}

impl Drop for StartClaim {
    fn drop(&mut self) {
        self.0.cancel();
    }
}
