//! What the person has asked for, from the click on. A Connect or a change of Lockdown is an entry here until it is
//! answered or can no longer reach the bridge, and what they ask for later acts on the entries it finds: an Unblock
//! withdraws those that [`Ask::ends_at_unblock`], a Cancel withdraws one. So the clicks take effect in the order they
//! were made, however long each one waits.
//!
//! An Exit withdraws those that [`Ask::ends_at_exit`], also the ones asked for once it has begun, and waits for the end
//! of every other request here, an Unblock and an update included.

use hole_common::attempt_id::AttemptId;
use hole_common::protocol::{BridgeRequest, SessionSource};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use tokio_util::sync::{CancellationToken, DropGuard};

/// Every request of the app that has not ended.
#[derive(Debug, Clone, Default)]
pub struct Asks(Arc<Mutex<Registry>>);

#[derive(Debug, Default)]
struct Registry {
    entries: HashMap<AttemptId, Entry>,
    /// Each is cancelled when its Unblock ends.
    unblocks: Vec<CancellationToken>,
    /// The requests an Exit waits for. Each is cancelled when its request ends.
    kept_by_exit: Vec<CancellationToken>,
    /// Whether an Exit has begun.
    exiting: bool,
}

#[derive(Debug)]
struct Entry {
    ask: Ask,
    /// Cancelled when the person takes the request back.
    withdrawn: CancellationToken,
    /// Whether an Unblock that withdrew the request has succeeded.
    unblocked: bool,
    stage: Stage,
}

#[derive(Debug)]
enum Stage {
    /// The dashboard window of this label recorded the click, and has not asked for the request to be sent yet.
    Unclaimed {
        window: String,
        /// See [`Asked::earlier`].
        earlier: Vec<CancellationToken>,
    },
    /// An [`Asked`] has it. The bridge has nothing of it to read.
    Held,
    /// The bridge may still have to read it.
    LetOut,
}

/// A Connect or a change of Lockdown the person asked for. Only this can send one. Dropped, it ends its entry, unless the
/// request may still arrive.
#[derive(Debug)]
#[must_use = "dropped, it ends what the person asked for"]
pub struct Asked {
    asks: Asks,
    id: AttemptId,
    ask: Ask,
    withdrawn: CancellationToken,
    /// The Unblocks that were open when the person asked.
    earlier: Vec<CancellationToken>,
    /// `None` for a request that no Exit waits for.
    _open: Option<DropGuard>,
    /// See [`answered_at`](Self::answered_at).
    answered_at: Option<u64>,
}

/// What an [`Asked`] asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ask {
    /// Connect as the system-wide settings say.
    Connect,
    LockdownOn,
    LockdownOff,
}

impl Ask {
    /// Whether an Unblock takes the request back.
    fn ends_at_unblock(self) -> bool {
        match self {
            Self::Connect => true,
            Self::LockdownOn => true,
            // The Unblock turns it off too, unless it fails.
            Self::LockdownOff => false,
        }
    }

    /// Whether an Exit takes the request back. It waits for any other.
    fn ends_at_exit(self) -> bool {
        match self {
            Self::Connect => true,
            Self::LockdownOn => false,
            Self::LockdownOff => false,
        }
    }
}

/// An Unblock the person asked for, for [`BridgeLink::unblock`](crate::state::BridgeLink::unblock) to send. It is open
/// until it is dropped.
#[derive(Debug)]
#[must_use = "it has withdrawn the requests before it, and is not sent yet"]
pub struct AskedUnblock {
    /// See [`UnblockRequest::supersedes`](hole_common::protocol::UnblockRequest::supersedes).
    pub(crate) supersedes: Vec<AttemptId>,
    pub(crate) _open: DropGuard,
}

/// An update the person confirmed. Hold it until the bridge has taken the update over, or the person has been told why
/// not.
#[derive(Debug)]
#[must_use = "dropped, it lets an Exit end the app"]
pub struct AskedUpdate {
    _open: DropGuard,
}

/// The person took the request back before it was let out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Withdrawn;

/// What a Cancel still has to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOutcome {
    /// The request never leaves the app, or it has been answered.
    Done,
    /// The bridge may have it, or may still get it.
    TellBridge,
}

impl Asks {
    /// Take this where the person asks, before anything is awaited or spawned.
    pub fn ask(&self, ask: Ask) -> Asked {
        self.ask_with_id(ask, AttemptId::mint())
    }

    fn ask_with_id(&self, ask: Ask, id: AttemptId) -> Asked {
        let mut registry = self.registry();
        let withdrawn = registry.enter(id.clone(), ask, Stage::Held);
        let earlier = registry.earlier_unblocks(ask);
        let open = (!ask.ends_at_exit()).then(|| registry.keep_by_exit().drop_guard());
        drop(registry);
        self.asked(id, ask, withdrawn, earlier, open)
    }

    /// Take this where the person confirms the update, as [`ask`](Self::ask).
    pub fn ask_update(&self) -> AskedUpdate {
        AskedUpdate {
            _open: self.registry().keep_by_exit().drop_guard(),
        }
    }

    /// As [`ask`](Self::ask), for a Connect clicked in the dashboard window `window`, which [claims](Self::claim) it by `id`.
    pub fn ask_in_window(&self, id: AttemptId, window: &str) {
        let mut registry = self.registry();
        if registry.exiting {
            return;
        }
        let earlier = registry.earlier_unblocks(Ask::Connect);
        let window = window.to_owned();
        registry.enter(id, Ask::Connect, Stage::Unclaimed { window, earlier });
    }

    /// The request a dashboard asked for. `None` if it was withdrawn since.
    pub fn claim(&self, id: &AttemptId) -> Option<Asked> {
        let mut registry = self.registry();
        let entry = registry.entries.get_mut(id)?;
        match std::mem::replace(&mut entry.stage, Stage::Held) {
            Stage::Unclaimed { earlier, .. } => {
                let (ask, withdrawn) = (entry.ask, entry.withdrawn.clone());
                drop(registry);
                debug_assert!(ask.ends_at_exit(), "a dashboard records only a Connect");
                Some(self.asked(id.clone(), ask, withdrawn, earlier, None))
            }
            taken @ (Stage::Held | Stage::LetOut) => {
                debug_assert!(false, "a dashboard sends a request once");
                entry.stage = taken;
                None
            }
        }
    }

    /// End what the dashboard window `window` asked for and will not claim: its page is gone.
    pub fn end_unclaimed(&self, window: &str) {
        self.registry()
            .entries
            .retain(|_, entry| !matches!(&entry.stage, Stage::Unclaimed { window: of, .. } if of == window));
    }

    /// Withdraw every request that [`Ask::ends_at_unblock`]. Take this where the person asks, as [`ask`](Self::ask).
    pub fn ask_unblock(&self) -> AskedUnblock {
        let mut registry = self.registry();
        let mut supersedes = Vec::new();
        for (id, entry) in &registry.entries {
            if entry.ask.ends_at_unblock() {
                entry.withdrawn.cancel();
                supersedes.push(id.clone());
            }
        }
        registry
            .entries
            .retain(|_, entry| !matches!(entry.stage, Stage::Unclaimed { .. }));
        let open = registry.keep_by_exit();
        registry.unblocks.push(open.clone());
        AskedUnblock {
            supersedes,
            _open: open.drop_guard(),
        }
    }

    /// An Unblock has succeeded. Of the requests the bridge may have, those withdrawn now are the ones it took back: a
    /// request asked for later leaves the app only after it has ended.
    pub fn unblocked(&self) {
        for entry in self.registry().entries.values_mut() {
            entry.unblocked |= entry.withdrawn.is_cancelled();
        }
    }

    /// An Exit has begun: withdraw every request that [`Ask::ends_at_exit`], and from now on each one as it is asked for.
    /// The ids are of those the bridge may have, or may still get.
    pub fn begin_exit(&self) -> Vec<AttemptId> {
        let mut registry = self.registry();
        registry.exiting = true;
        let mut let_out = Vec::new();
        registry.entries.retain(|id, entry| {
            if !entry.ask.ends_at_exit() {
                return true;
            }
            entry.withdrawn.cancel();
            match entry.stage {
                Stage::Unclaimed { .. } => false,
                Stage::Held => true,
                Stage::LetOut => {
                    let_out.push(id.clone());
                    true
                }
            }
        });
        let_out
    }

    /// Returns once every request an Exit waits for has ended, those asked for meanwhile included.
    pub async fn kept_by_exit_ended(&self) {
        while let Some(open) = self.first_kept_by_exit() {
            open.cancelled().await;
        }
    }

    fn first_kept_by_exit(&self) -> Option<CancellationToken> {
        let registry = self.registry();
        registry.kept_by_exit.iter().find(|open| !open.is_cancelled()).cloned()
    }

    /// Withdraw the request of this id.
    pub fn cancel(&self, id: &AttemptId) -> CancelOutcome {
        let mut registry = self.registry();
        let Some(entry) = registry.entries.get(id) else {
            return CancelOutcome::Done;
        };
        entry.withdrawn.cancel();
        match entry.stage {
            Stage::Unclaimed { .. } => {
                registry.entries.remove(id);
                CancelOutcome::Done
            }
            Stage::Held => CancelOutcome::Done,
            Stage::LetOut => CancelOutcome::TellBridge,
        }
    }

    fn asked(
        &self,
        id: AttemptId,
        ask: Ask,
        withdrawn: CancellationToken,
        earlier: Vec<CancellationToken>,
        open: Option<DropGuard>,
    ) -> Asked {
        Asked {
            asks: self.clone(),
            id,
            ask,
            withdrawn,
            earlier,
            _open: open,
            answered_at: None,
        }
    }

    fn registry(&self) -> MutexGuard<'_, Registry> {
        self.0.lock().expect("nothing panics under it")
    }
}

/// The token of one click. No scope of the app encloses it: only what the person does next, or the end of the request,
/// cancels it.
#[allow(clippy::disallowed_methods)]
fn click_token() -> CancellationToken {
    CancellationToken::new()
}

impl Registry {
    fn enter(&mut self, id: AttemptId, ask: Ask, stage: Stage) -> CancellationToken {
        let withdrawn = click_token();
        if self.exiting && ask.ends_at_exit() {
            withdrawn.cancel();
        }
        let entry = Entry {
            ask,
            withdrawn: withdrawn.clone(),
            unblocked: false,
            stage,
        };
        let before = self.entries.insert(id, entry);
        debug_assert!(before.is_none(), "an attempt id is used once");
        withdrawn
    }

    /// The open Unblocks that `ask` waits for: those that would have taken it back.
    fn earlier_unblocks(&mut self, ask: Ask) -> Vec<CancellationToken> {
        self.unblocks.retain(|unblock| !unblock.is_cancelled());
        if ask.ends_at_unblock() {
            self.unblocks.clone()
        } else {
            Vec::new()
        }
    }

    /// An Exit waits until the token is cancelled.
    fn keep_by_exit(&mut self) -> CancellationToken {
        self.kept_by_exit.retain(|open| !open.is_cancelled());
        let open = click_token();
        self.kept_by_exit.push(open.clone());
        open
    }
}

impl Asked {
    /// Returns once the person has taken the request back.
    pub async fn withdrawn(&self) {
        self.withdrawn.cancelled().await;
    }

    pub fn is_withdrawn(&self) -> bool {
        self.withdrawn.is_cancelled()
    }

    /// Whether an Unblock that took the request back has succeeded. The bridge refuses the request after that Unblock, so
    /// one it carried out came before.
    pub fn is_unblocked(&self) -> bool {
        self.asks.registry().entries.get(&self.id).expect("held").unblocked
    }

    /// Returns once every Unblock that was open when the person asked, and would have taken the request back, has ended.
    pub async fn earlier_unblocks_ended(&self) {
        for unblock in &self.earlier {
            unblock.cancelled().await;
        }
    }

    pub fn ask(&self) -> Ask {
        self.ask
    }

    /// The [`seq`](crate::state::ProxySnapshot::seq) of the app's state once it held how the send ended. `None` until
    /// the request has been sent.
    pub fn answered_at(&self) -> Option<u64> {
        self.answered_at
    }

    pub(crate) fn set_answered_at(&mut self, seq: u64) {
        self.answered_at = Some(seq);
    }

    /// The request to send. It is still in the app: [`let_out`](Self::let_out) comes before it leaves.
    pub fn request(&self) -> BridgeRequest {
        let attempt_id = self.id.clone();
        match self.ask {
            Ask::Connect => BridgeRequest::Start {
                source: SessionSource::Settings,
                attempt_id,
            },
            Ask::LockdownOn => BridgeRequest::LockdownOn { attempt_id },
            Ask::LockdownOff => BridgeRequest::LockdownOff,
        }
    }

    /// The request is about to leave the app, unless it has been withdrawn. [`came_back`](Self::came_back) ends this.
    pub fn let_out(&mut self) -> Result<(), Withdrawn> {
        let mut registry = self.asks.registry();
        if self.withdrawn.is_cancelled() {
            return Err(Withdrawn);
        }
        registry.entries.get_mut(&self.id).expect("held").stage = Stage::LetOut;
        Ok(())
    }

    /// The send has ended. A request that `may_still_arrive` stays let out.
    pub fn came_back(&mut self, may_still_arrive: bool) {
        if !may_still_arrive {
            self.asks.registry().entries.get_mut(&self.id).expect("held").stage = Stage::Held;
        }
    }
}

impl Drop for Asked {
    fn drop(&mut self) {
        let mut registry = self.asks.registry();
        if matches!(registry.entries.get(&self.id), Some(entry) if matches!(entry.stage, Stage::Held)) {
            registry.entries.remove(&self.id);
        }
    }
}

#[cfg(test)]
#[path = "asked_tests.rs"]
pub(crate) mod asked_tests;
