//! What the person has asked for, from the click on. A Connect, a change of Lockdown or of the settings, and an update
//! are each an entry here until they are answered or can no longer reach the bridge, and what the person asks for later
//! acts on the entries it finds: an Unblock withdraws those that [`Kind::ends_at_unblock`], a Cancel withdraws one. So
//! the clicks take effect in the order they were made, however long each one waits.
//!
//! A request that waits for an administrator's permission is in a file by then. It is taken back together with its entry,
//! in one step, unless the elevated helper has it: then it is a request the bridge may have.
//!
//! An Exit withdraws the entries that are [`AtExit::TakenBack`], also those asked for once it has begun, and waits for
//! the end of every other one and of every Unblock. It ends in one step with the last of them, and nothing is taken
//! after that. If one of them has failed, the Exit is given up instead, so that the person can be told.

use hole_common::attempt_id::AttemptId;
use hole_common::protocol::{BridgeRequest, SessionSource};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::handover::Handover;

/// Every request of the app that has not ended.
#[derive(Debug, Clone, Default)]
pub struct Asks(Arc<Shared>);

#[derive(Debug, Default)]
struct Shared {
    registry: Mutex<Registry>,
    /// Notified after each change of the registry.
    changed: Notify,
}

#[derive(Debug, Default)]
struct Registry {
    entries: HashMap<AttemptId, Entry>,
    /// Each is cancelled when its Unblock ends.
    unblocks: Vec<CancellationToken>,
    /// How many failures the person is being told of. See [`Message`].
    messages: usize,
    phase: Phase,
}

/// Whether the app takes requests.
#[derive(Debug, Clone, Copy, Default)]
enum Phase {
    #[default]
    Taking,
    /// An Exit has begun. It takes requests, and withdraws those it does not wait for.
    Exiting {
        /// Whether a request that the Exit waited for has failed.
        failed: bool,
    },
    /// The app goes and a successor takes over. Nothing is taken, unless an Exit overtakes this.
    Relaunching,
    /// The app goes. Nothing is taken.
    Gone,
}

impl Phase {
    fn takes_requests(self) -> bool {
        match self {
            Self::Taking => true,
            Self::Exiting { .. } => true,
            Self::Relaunching => false,
            Self::Gone => false,
        }
    }

    fn is_exiting(self) -> bool {
        match self {
            Self::Taking => false,
            Self::Exiting { .. } => true,
            Self::Relaunching => false,
            Self::Gone => false,
        }
    }
}

#[derive(Debug)]
struct Entry {
    kind: Kind,
    /// Cancelled when the request is taken back.
    withdrawn: CancellationToken,
    /// Whether an Unblock that withdrew the request has succeeded.
    unblocked: bool,
    stage: Stage,
    /// Whether somebody still acts on the request. One that was dropped while the bridge may still have to read it is
    /// kept for an Unblock to name, and nothing waits for it.
    live: bool,
}

#[derive(Debug)]
enum Stage {
    /// The dashboard window of this label recorded the click, and has not asked for the request to be sent yet.
    Unclaimed {
        window: String,
        /// See [`Asked::earlier`].
        earlier: Vec<CancellationToken>,
    },
    /// The app has it. The bridge has nothing of it to read.
    Held,
    /// As [`Held`](Self::Held), and what comes next is the person's to answer.
    Asking,
    /// The elevated helper is to send it. It has not, unless [`Handover::take_back`] fails.
    WithHelper(Arc<Handover>),
    /// The bridge may still have to read it.
    LetOut,
}

/// What an [`Entry`] is a request for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Connect,
    LockdownOn,
    LockdownOff,
    /// A change of the settings.
    Change,
    /// The installation of an update.
    Update,
}

/// What an Exit does with a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AtExit {
    TakenBack,
    WaitedFor,
}

impl Kind {
    /// Whether an Unblock takes the request back.
    fn ends_at_unblock(self) -> bool {
        match self {
            Self::Connect => true,
            Self::LockdownOn => true,
            // The Unblock turns it off too, unless it fails.
            Self::LockdownOff => false,
            Self::Change => false,
            Self::Update => false,
        }
    }

    fn at_exit(self, stage: &Stage) -> AtExit {
        match self {
            Self::Connect => AtExit::TakenBack,
            Self::LockdownOn => AtExit::WaitedFor,
            Self::LockdownOff => AtExit::WaitedFor,
            Self::Change => match stage {
                Stage::Unclaimed { .. } => AtExit::WaitedFor,
                Stage::Held => AtExit::WaitedFor,
                // The person may never answer.
                Stage::Asking => AtExit::TakenBack,
                Stage::WithHelper(_) => AtExit::TakenBack,
                Stage::LetOut => AtExit::WaitedFor,
            },
            // Hole offers it again at its next start.
            Self::Update => match stage {
                Stage::Unclaimed { .. } => AtExit::TakenBack,
                Stage::Held => AtExit::TakenBack,
                Stage::Asking => AtExit::TakenBack,
                Stage::WithHelper(_) => AtExit::TakenBack,
                Stage::LetOut => AtExit::WaitedFor,
            },
        }
    }
}

/// The app's hold on one entry. Dropped, it ends the entry, unless the request may still arrive.
#[derive(Debug)]
pub(crate) struct Ticket {
    asks: Asks,
    id: AttemptId,
    withdrawn: CancellationToken,
}

/// A Connect or a change of Lockdown the person asked for. Only this can send one. Dropped, it ends its entry, unless the
/// request may still arrive.
#[derive(Debug)]
#[must_use = "dropped, it ends what the person asked for"]
pub struct Asked {
    ticket: Ticket,
    ask: Ask,
    /// The Unblocks that were open when the person asked.
    earlier: Vec<CancellationToken>,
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
    fn kind(self) -> Kind {
        match self {
            Self::Connect => Kind::Connect,
            Self::LockdownOn => Kind::LockdownOn,
            Self::LockdownOff => Kind::LockdownOff,
        }
    }
}

/// An Unblock the person asked for, for [`BridgeLink::unblock`](crate::state::BridgeLink::unblock) to send. It is open
/// until it is dropped: keep it until a failure has been [recorded](Self::failed).
#[derive(Debug)]
#[must_use = "it has withdrawn the requests before it, and is not sent yet"]
pub struct AskedUnblock {
    asks: Asks,
    /// See [`UnblockRequest::supersedes`](hole_common::protocol::UnblockRequest::supersedes).
    supersedes: Vec<AttemptId>,
    open: CancellationToken,
    /// Whether the app still took requests.
    taken: bool,
}

/// A change of the settings the person made. It is open until it is dropped: keep it until a failure has been
/// [recorded](Self::failed).
#[derive(Debug)]
#[must_use = "dropped, it ends the change"]
pub struct AskedChange(Ticket);

/// An update the person chose to install.
#[derive(Debug)]
#[must_use = "dropped, it ends the update"]
pub struct AskedUpdate(Ticket);

/// Something the person is being told of a request. A relaunch waits until it is dropped; an Exit does not.
#[derive(Debug)]
#[must_use = "hold it until the person has closed the message"]
pub struct Message {
    asks: Asks,
    ends_exit: bool,
}

impl Message {
    /// Whether it tells of a failure that ends an Exit.
    pub fn ends_exit(&self) -> bool {
        self.ends_exit
    }
}

/// The request was taken back before it was let out.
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
        let (ticket, earlier) = self.enter(ask.kind(), id);
        Asked {
            ticket,
            ask,
            earlier,
            answered_at: None,
        }
    }

    /// As [`ask`](Self::ask), for a change of the settings.
    pub fn ask_change(&self) -> AskedChange {
        AskedChange(self.enter(Kind::Change, AttemptId::mint()).0)
    }

    /// As [`ask`](Self::ask), where the person chooses to install an update.
    pub fn ask_update(&self) -> AskedUpdate {
        AskedUpdate(self.enter(Kind::Update, AttemptId::mint()).0)
    }

    fn enter(&self, kind: Kind, id: AttemptId) -> (Ticket, Vec<CancellationToken>) {
        let (withdrawn, earlier) = self.change(|registry| {
            let earlier = registry.earlier_unblocks(kind);
            (registry.enter(id.clone(), kind, Stage::Held), earlier)
        });
        (self.ticket(id, withdrawn), earlier)
    }

    /// As [`ask`](Self::ask), for a Connect clicked in the dashboard window `window`, which [claims](Self::claim) it by `id`.
    pub fn ask_in_window(&self, id: AttemptId, window: &str) {
        self.enter_unclaimed(Kind::Connect, id, window);
    }

    /// As [`ask_in_window`](Self::ask_in_window), for a change of the settings, which the window
    /// [claims](Self::claim_change) when it has sent the ones before it.
    pub fn ask_change_in_window(&self, id: AttemptId, window: &str) {
        self.enter_unclaimed(Kind::Change, id, window);
    }

    fn enter_unclaimed(&self, kind: Kind, id: AttemptId, window: &str) {
        self.change(|registry| {
            let earlier = registry.earlier_unblocks(kind);
            let window = window.to_owned();
            let withdrawn = registry.enter(id.clone(), kind, Stage::Unclaimed { window, earlier });
            if withdrawn.is_cancelled() {
                registry.entries.remove(&id);
            }
        });
    }

    /// The Connect a dashboard asked for. `None` if it was withdrawn since.
    pub fn claim(&self, id: &AttemptId) -> Option<Asked> {
        let (ticket, earlier) = self.claim_ticket(id, Kind::Connect)?;
        Some(Asked {
            ticket,
            ask: Ask::Connect,
            earlier,
            answered_at: None,
        })
    }

    /// The change of the settings a dashboard asked for. `None` if the app took no more requests.
    pub fn claim_change(&self, id: &AttemptId) -> Option<AskedChange> {
        self.claim_ticket(id, Kind::Change)
            .map(|(ticket, _)| AskedChange(ticket))
    }

    fn claim_ticket(&self, id: &AttemptId, kind: Kind) -> Option<(Ticket, Vec<CancellationToken>)> {
        let (withdrawn, earlier) = self.change(|registry| {
            let entry = registry.entries.get_mut(id)?;
            debug_assert_eq!(entry.kind, kind, "a dashboard sends what it asked for");
            match std::mem::replace(&mut entry.stage, Stage::Held) {
                Stage::Unclaimed { earlier, .. } => Some((entry.withdrawn.clone(), earlier)),
                taken @ (Stage::Held | Stage::Asking | Stage::WithHelper(_) | Stage::LetOut) => {
                    debug_assert!(false, "a dashboard sends a request once");
                    entry.stage = taken;
                    None
                }
            }
        })?;
        Some((self.ticket(id.clone(), withdrawn), earlier))
    }

    /// End what the dashboard window `window` asked for and will not claim: its page is gone.
    pub fn end_unclaimed(&self, window: &str) {
        self.change(|registry| {
            registry
                .entries
                .retain(|_, entry| !matches!(&entry.stage, Stage::Unclaimed { window: of, .. } if of == window))
        });
    }

    /// Withdraw every request that [`Kind::ends_at_unblock`]. Take this where the person asks, as [`ask`](Self::ask).
    pub fn ask_unblock(&self) -> AskedUnblock {
        self.change(|registry| {
            let open = click_token();
            let taken = registry.phase.takes_requests();
            let mut supersedes = Vec::new();
            if taken {
                registry.entries.retain(|id, entry| {
                    if !entry.kind.ends_at_unblock() {
                        return true;
                    }
                    supersedes.push(id.clone());
                    entry.withdraw();
                    !matches!(entry.stage, Stage::Unclaimed { .. })
                });
                registry.unblocks.retain(|unblock| !unblock.is_cancelled());
                registry.unblocks.push(open.clone());
            }
            AskedUnblock {
                asks: self.clone(),
                supersedes,
                open,
                taken,
            }
        })
    }

    /// An Unblock has succeeded. Of the requests the bridge may have, those withdrawn now are the ones it took back: a
    /// request asked for later leaves the app only after it has ended.
    pub fn unblocked(&self) {
        self.change(|registry| {
            for entry in registry.entries.values_mut() {
                entry.unblocked |= entry.withdrawn.is_cancelled();
            }
        });
    }

    /// An Exit has begun: withdraw every request that is [`AtExit::TakenBack`], and from now on each one as it comes to
    /// be. The ids are of the Connects the bridge may have, or may still get. `None` if the app is going already, by an
    /// Exit or after one.
    ///
    /// `begun` runs in one step with the start of the Exit, as the two of [`exit_ended`](Self::exit_ended) do with its
    /// end. None of the three may call this again.
    pub fn begin_exit(&self, begun: impl FnOnce()) -> Option<Vec<AttemptId>> {
        self.change(|registry| {
            match registry.phase {
                Phase::Taking => {}
                Phase::Relaunching => {}
                Phase::Exiting { .. } => return None,
                Phase::Gone => return None,
            }
            registry.phase = Phase::Exiting { failed: false };
            begun();
            let mut let_out = Vec::new();
            registry.entries.retain(|id, entry| {
                match entry.meet_exit() {
                    AtExit::TakenBack => {}
                    AtExit::WaitedFor => return true,
                }
                match entry.stage {
                    Stage::Unclaimed { .. } => return false,
                    Stage::Held => {}
                    Stage::Asking => {}
                    Stage::WithHelper(_) => unreachable!("withdrawn, it is taken back or let out"),
                    Stage::LetOut => let_out.push(id.clone()),
                }
                true
            });
            Some(let_out)
        })
    }

    /// Returns once the Exit has ended. As soon as a request it waited for has failed it is given up: the app takes
    /// requests as before, and `given_up` runs. Once nothing it waits for is open nothing more is taken, and `goes` runs.
    pub async fn exit_ended<T>(&self, given_up: impl FnOnce() -> T, goes: impl FnOnce() -> T) -> T {
        loop {
            // Before the look, so that no change after it is missed.
            let changed = self.0.changed.notified();
            {
                let mut registry = self.registry();
                match registry.phase {
                    Phase::Exiting { failed: true } => {
                        registry.phase = Phase::Taking;
                        return given_up();
                    }
                    Phase::Exiting { failed: false } if registry.exit_waits() => {}
                    Phase::Exiting { failed: false } => {
                        registry.phase = Phase::Gone;
                        return goes();
                    }
                    Phase::Taking => unreachable!("an Exit ends once"),
                    Phase::Relaunching => unreachable!("no relaunch overtakes an Exit"),
                    Phase::Gone => unreachable!("an Exit ends once"),
                }
            }
            changed.await;
        }
    }

    /// Returns once no request is open and no failure is being told, or an Exit has begun.
    pub async fn ended(&self) {
        self.once_ended(|| true, |_| {}).await;
    }

    /// Returns once nothing is open, as [`ended`](Self::ended) does. In the same step nothing more is taken, for a
    /// successor to take over, and `goes` runs. `false`, and nothing of that, if an Exit has begun, which decides whether
    /// the app goes, or as soon as the app `is_to_go` no more: an Exit that was given up has overtaken what it was to go
    /// for. As with [`begin_exit`](Self::begin_exit), neither of the two may call this again.
    pub async fn close_for_relaunch(&self, is_to_go: impl Fn() -> bool, goes: impl FnOnce()) -> bool {
        let close = |registry: &mut Registry| {
            registry.phase = Phase::Relaunching;
            goes();
        };
        self.once_ended(is_to_go, close).await
    }

    async fn once_ended(&self, is_to_go: impl Fn() -> bool, then: impl FnOnce(&mut Registry)) -> bool {
        loop {
            let changed = self.0.changed.notified();
            {
                let mut registry = self.registry();
                match registry.phase {
                    Phase::Taking => {
                        if !is_to_go() {
                            return false;
                        }
                        if !registry.is_any_open() {
                            then(&mut registry);
                            return true;
                        }
                    }
                    Phase::Relaunching => return true,
                    Phase::Exiting { .. } => return false,
                    Phase::Gone => return false,
                }
            }
            changed.await;
        }
    }

    /// Withdraw the request of this id.
    pub fn cancel(&self, id: &AttemptId) -> CancelOutcome {
        self.change(|registry| {
            let Some(entry) = registry.entries.get_mut(id) else {
                return CancelOutcome::Done;
            };
            entry.withdraw();
            match entry.stage {
                Stage::Unclaimed { .. } => {
                    registry.entries.remove(id);
                    CancelOutcome::Done
                }
                Stage::Held => CancelOutcome::Done,
                Stage::Asking => CancelOutcome::Done,
                Stage::WithHelper(_) => unreachable!("withdrawn, it is taken back or let out"),
                Stage::LetOut => CancelOutcome::TellBridge,
            }
        })
    }

    /// The person is told that a request has failed. Call it before the request ends: an Exit that waits for it is then
    /// given up.
    fn fail(&self) -> Message {
        let ends_exit = self.change(|registry| {
            registry.messages += 1;
            let Phase::Exiting { failed } = &mut registry.phase else {
                return false;
            };
            *failed = true;
            true
        });
        Message {
            asks: self.clone(),
            ends_exit,
        }
    }

    /// The person is told something that is no failure.
    fn tell(&self) -> Message {
        self.change(|registry| registry.messages += 1);
        Message {
            asks: self.clone(),
            ends_exit: false,
        }
    }

    fn ticket(&self, id: AttemptId, withdrawn: CancellationToken) -> Ticket {
        Ticket {
            asks: self.clone(),
            id,
            withdrawn,
        }
    }

    fn registry(&self) -> MutexGuard<'_, Registry> {
        self.0.registry.lock().expect("nothing panics under it")
    }

    fn change<T>(&self, change: impl FnOnce(&mut Registry) -> T) -> T {
        let result = change(&mut self.registry());
        self.0.changed.notify_waiters();
        result
    }
}

impl hole::selfheal::OpenRequests for Asks {
    fn wait_until_ended(&self) {
        tauri::async_runtime::block_on(self.ended());
    }

    fn close(&self, is_to_go: impl Fn() -> bool, goes: impl FnOnce()) -> bool {
        tauri::async_runtime::block_on(self.close_for_relaunch(is_to_go, goes))
    }
}

/// The token of one click. No scope of the app encloses it: only what the person does next, or the end of the request,
/// cancels it.
#[allow(clippy::disallowed_methods)]
fn click_token() -> CancellationToken {
    CancellationToken::new()
}

impl Registry {
    fn enter(&mut self, id: AttemptId, kind: Kind, stage: Stage) -> CancellationToken {
        let withdrawn = click_token();
        if !self.phase.takes_requests() {
            tracing::info!(?kind, "the app is going: this is not carried out");
            withdrawn.cancel();
        }
        let mut entry = Entry {
            kind,
            withdrawn: withdrawn.clone(),
            unblocked: false,
            stage,
            live: true,
        };
        if self.phase.is_exiting() {
            entry.meet_exit();
        }
        let before = self.entries.insert(id, entry);
        debug_assert!(before.is_none(), "an attempt id is used once");
        withdrawn
    }

    /// The open Unblocks that a request of this `kind` waits for: those that would have taken it back.
    fn earlier_unblocks(&mut self, kind: Kind) -> Vec<CancellationToken> {
        self.unblocks.retain(|unblock| !unblock.is_cancelled());
        if kind.ends_at_unblock() {
            self.unblocks.clone()
        } else {
            Vec::new()
        }
    }

    fn set_stage(&mut self, id: &AttemptId, stage: Stage) {
        let exiting = self.phase.is_exiting();
        let entry = self.entries.get_mut(id).expect("held");
        entry.stage = stage;
        if exiting {
            entry.meet_exit();
        }
    }

    fn exit_waits(&self) -> bool {
        let entry_waits = |entry: &Entry| {
            entry.live && !entry.withdrawn.is_cancelled() && entry.kind.at_exit(&entry.stage) == AtExit::WaitedFor
        };
        self.is_unblock_open() || self.entries.values().any(entry_waits)
    }

    fn is_any_open(&self) -> bool {
        self.messages > 0 || self.is_unblock_open() || self.entries.values().any(|entry| entry.live)
    }

    fn is_unblock_open(&self) -> bool {
        self.unblocks.iter().any(|unblock| !unblock.is_cancelled())
    }
}

impl Entry {
    /// The person takes the request back.
    fn withdraw(&mut self) {
        let _ = self.take_from_helper();
        self.withdrawn.cancel();
    }

    /// Takes a request that is [`Stage::WithHelper`] out of the helper's hands. Afterwards it is in the app's or the
    /// bridge may have it, and any other request is where it was. `false` if the helper has it.
    fn take_from_helper(&mut self) -> bool {
        let Stage::WithHelper(handover) = &self.stage else {
            return true;
        };
        let taken = handover.take_back();
        self.stage = if taken { Stage::Held } else { Stage::LetOut };
        taken
    }

    /// An Exit is under way. Answers what it does with the request.
    fn meet_exit(&mut self) -> AtExit {
        match self.kind.at_exit(&self.stage) {
            AtExit::TakenBack => {}
            AtExit::WaitedFor => return AtExit::WaitedFor,
        }
        if !self.take_from_helper() && self.kind.at_exit(&self.stage) == AtExit::WaitedFor {
            return AtExit::WaitedFor;
        }
        self.withdrawn.cancel();
        AtExit::TakenBack
    }
}

impl Ticket {
    async fn withdrawn(&self) {
        self.withdrawn.cancelled().await;
    }

    pub(crate) fn is_withdrawn(&self) -> bool {
        self.withdrawn.is_cancelled()
    }

    /// The elevated helper is about to be started, to send the request as it is in `handover`. Fails if it has been
    /// withdrawn. [`came_back`](Self::came_back) ends this.
    pub(crate) fn hand_over(&self, handover: Arc<Handover>) -> Result<(), Withdrawn> {
        self.advance(Stage::WithHelper(handover))
    }

    /// The send, or the elevated helper, has ended. A request that `may_still_arrive` is let out, unless it was taken
    /// back from the helper.
    pub(crate) fn came_back(&self, may_still_arrive: bool) {
        self.asks.change(|registry| {
            let stage = &registry.entries.get(&self.id).expect("held").stage;
            let stage = match stage {
                Stage::Unclaimed { .. } => unreachable!("a ticket is of a claimed request"),
                Stage::Asking => unreachable!("it was sent"),
                // Taken back from the helper.
                Stage::Held => Stage::Held,
                Stage::WithHelper(_) | Stage::LetOut if may_still_arrive => Stage::LetOut,
                Stage::WithHelper(_) | Stage::LetOut => Stage::Held,
            };
            registry.set_stage(&self.id, stage);
        });
    }

    /// Moves to `stage`, unless the request has been withdrawn, or is by that.
    fn advance(&self, stage: Stage) -> Result<(), Withdrawn> {
        self.asks.change(|registry| {
            if self.withdrawn.is_cancelled() {
                return Err(Withdrawn);
            }
            registry.set_stage(&self.id, stage);
            if self.withdrawn.is_cancelled() {
                return Err(Withdrawn);
            }
            Ok(())
        })
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.asks.change(|registry| {
            let Some(entry) = registry.entries.get_mut(&self.id) else {
                return;
            };
            match entry.stage {
                Stage::Unclaimed { .. } => debug_assert!(false, "a ticket is of a claimed request"),
                Stage::Held => drop(registry.entries.remove(&self.id)),
                Stage::Asking => drop(registry.entries.remove(&self.id)),
                Stage::WithHelper(_) => drop(registry.entries.remove(&self.id)),
                Stage::LetOut => entry.live = false,
            }
        });
    }
}

impl Asked {
    /// Returns once the person has taken the request back.
    pub async fn withdrawn(&self) {
        self.ticket.withdrawn().await;
    }

    pub fn is_withdrawn(&self) -> bool {
        self.ticket.is_withdrawn()
    }

    /// Whether an Unblock that took the request back has succeeded. The bridge refuses the request after that Unblock, so
    /// one it carried out came before.
    pub fn is_unblocked(&self) -> bool {
        let registry = self.ticket.asks.registry();
        registry.entries.get(&self.ticket.id).expect("held").unblocked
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
        let attempt_id = self.ticket.id.clone();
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
        if self.is_withdrawn() {
            return Err(Withdrawn);
        }
        self.ticket.advance(Stage::LetOut)
    }

    /// For the elevated helper to send the request.
    pub(crate) fn ticket(&self) -> &Ticket {
        &self.ticket
    }

    /// The send has ended. A request that `may_still_arrive` stays let out.
    pub fn came_back(&mut self, may_still_arrive: bool) {
        self.ticket.came_back(may_still_arrive);
    }

    /// The request has failed, and the person is told. An Exit that waits for it is given up.
    pub fn failed(&self) -> Message {
        self.ticket.asks.fail()
    }
}

impl AskedUnblock {
    /// The request to send. `None` if the app was going when the person asked.
    pub fn request(&self) -> Option<BridgeRequest> {
        self.taken.then(|| BridgeRequest::Unblock {
            supersedes: self.supersedes.clone(),
        })
    }

    /// As [`Asked::failed`].
    pub fn failed(&self) -> Message {
        self.asks.fail()
    }

    /// The person is told that no answer has come yet. An Exit goes on waiting for it.
    pub fn unanswered(&self) -> Message {
        self.asks.tell()
    }
}

impl Drop for AskedUnblock {
    fn drop(&mut self) {
        self.asks.change(|_| self.open.cancel());
    }
}

impl AskedChange {
    /// Returns once an Exit has taken the change back.
    pub async fn withdrawn(&self) {
        self.0.withdrawn().await;
    }

    pub fn is_withdrawn(&self) -> bool {
        self.0.is_withdrawn()
    }

    /// What comes next is the person's to answer: from now on an Exit takes the change back, unless the elevated helper
    /// has it. [`answered`](Self::answered) ends this.
    pub fn asks_the_person(&self) -> Result<(), Withdrawn> {
        self.0.advance(Stage::Asking)
    }

    /// The person has answered, and the app goes on with the change, unless an Exit has taken it back.
    pub fn answered(&self) -> Result<(), Withdrawn> {
        self.0.advance(Stage::Held)
    }

    /// As [`Asked::ticket`].
    pub(crate) fn ticket(&self) -> &Ticket {
        &self.0
    }

    /// As [`Asked::failed`].
    pub fn failed(&self) -> Message {
        self.0.asks.fail()
    }

    /// The person is told something else of the change. An Exit does not wait for it.
    pub fn told(&self) -> Message {
        self.0.asks.tell()
    }
}

impl AskedUpdate {
    /// Returns once an Exit has taken the update back.
    pub async fn withdrawn(&self) {
        self.0.withdrawn().await;
    }

    /// The bridge is about to be told to install the update, unless an Exit has taken it back. From now on an Exit waits
    /// for the [answer](Self::came_back).
    pub fn let_out(&mut self) -> Result<(), Withdrawn> {
        self.0.advance(Stage::LetOut)
    }

    /// The send has ended. Fails if an Exit is under way: it does not wait for the person to be told.
    pub fn came_back(&mut self) -> Result<(), Withdrawn> {
        self.0.advance(Stage::Held)
    }
}

impl Drop for Message {
    fn drop(&mut self) {
        self.asks.change(|registry| registry.messages -= 1);
    }
}

#[cfg(test)]
#[path = "asked_tests.rs"]
pub(crate) mod asked_tests;
