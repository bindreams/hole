//! Whether the app may still start the service. An Exit puts an end to that, and so does taking back the request that the
//! start is for. Each start is claimed under the registry's lock right before it is asked for. So it is claimed before the
//! Exit, whose Stop then goes to the bridge that comes up, or not at all.

use super::*;

/// The starts that the app has claimed.
#[derive(Debug, Default)]
pub(super) struct ClaimedStarts {
    /// Of the service manager. Each is cancelled when the manager has answered.
    asked_for: Vec<CancellationToken>,
    /// How many connects were made that start the service.
    connects: u64,
    /// How many of them came before a connection that a bridge has answered on. It is the bridge they started, or a later
    /// one.
    answered: u64,
}

impl ClaimedStarts {
    /// Of those asked of the service manager.
    fn open(&mut self) -> &[CancellationToken] {
        self.asked_for.retain(|start| !start.is_cancelled());
        &self.asked_for
    }
}

impl Phase {
    fn may_start_the_service(self) -> bool {
        match self {
            Self::Taking => true,
            Self::Exiting { .. } => false,
            // Its successor serves the same person.
            Self::Relaunching => true,
            Self::Gone => false,
        }
    }
}

/// The right to start the service, for one request or for the app, until it is [claimed](Self::claim).
#[derive(Debug, Clone)]
pub struct Starts {
    asks: Asks,
    /// Of the request. `None` if only an Exit takes the right away.
    withdrawn: Option<CancellationToken>,
}

/// The service manager is being asked for a start. Dropped, that is over.
#[derive(Debug)]
#[must_use = "dropped, it lets an Exit go on"]
pub(crate) struct StartClaim(CancellationToken);

impl Asks {
    /// For what the person cannot take back by itself.
    pub fn starts(&self) -> Starts {
        Starts {
            asks: self.clone(),
            withdrawn: None,
        }
    }

    /// Returns once the service manager has answered for each start that is claimed by now.
    pub(crate) async fn claimed_starts_over(&self) {
        let claimed = Earlier(self.registry().starts.open().to_vec());
        claimed.over().await;
    }
}

impl Asked {
    pub(crate) fn starts(&self) -> Starts {
        let hold = &self.ticket.hold;
        Starts {
            asks: hold.asks.clone(),
            withdrawn: Some(hold.withdrawn.clone()),
        }
    }
}

impl Starts {
    /// Call it right before the service manager is asked for a start, and keep the claim until the manager has answered.
    /// `None` if an Exit has begun or the request was taken back.
    pub(crate) fn claim(&self) -> Option<StartClaim> {
        let mut registry = self.registry_if_granted()?;
        let over = click_token();
        registry.starts.open();
        registry.starts.asked_for.push(over.clone());
        Some(StartClaim(over))
    }

    /// As [`claim`](Self::claim), right before a connect that starts the service. Whether it may be made.
    pub(crate) fn claim_connect(&self) -> bool {
        let Some(mut registry) = self.registry_if_granted() else {
            return false;
        };
        registry.starts.connects += 1;
        true
    }

    /// How many connects were claimed so far, for [`answered`](Self::answered).
    pub(crate) fn connects(&self) -> u64 {
        self.asks.registry().starts.connects
    }

    /// A bridge has answered on a connection that was opened after so many `connects`.
    pub(crate) fn answered(&self, connects: u64) {
        let starts = &mut self.asks.registry().starts;
        starts.answered = starts.answered.max(connects);
    }

    /// Whether a connect of this app may have started a bridge that is yet to come up.
    pub(crate) fn is_bridge_to_come(&self) -> bool {
        let starts = &self.asks.registry().starts;
        starts.connects > starts.answered
    }

    fn registry_if_granted(&self) -> Option<MutexGuard<'_, Registry>> {
        let registry = self.asks.registry();
        let is_withdrawn = self.withdrawn.as_ref().is_some_and(CancellationToken::is_cancelled);
        (registry.phase.may_start_the_service() && !is_withdrawn).then_some(registry)
    }
}

impl Drop for StartClaim {
    fn drop(&mut self) {
        self.0.cancel();
    }
}
