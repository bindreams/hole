//! What the person has asked for, from the click on. A Connect, a change of Lockdown or of the settings, and an update
//! are each an entry here until they are answered or can no longer reach the bridge, and what the person asks for later
//! acts on the entries it finds: an Unblock withdraws those that [`Kind::ends_at_unblock`], a Cancel withdraws one, and a
//! change of the settings waits for the changes before it. So the clicks take effect in the order they were made, however
//! long each one waits.
//!
//! A request that waits for an administrator's permission is in a file by then. It is taken back together with its entry,
//! in one step, unless the elevated helper has it: then it is a request the bridge may have.
//!
//! An Exit withdraws the entries that are [`AtExit::TakenBack`], also those asked for once it has begun, and waits for
//! the end of every other one and of every Unblock. It ends in one step with the last of them, and nothing is taken
//! after that. If one of them has failed, the Exit is given up instead, so that the person can be told. What it had taken
//! back by then is told with that ([`Untold`]).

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
    /// See [`Untold`]. Dropped with an app that goes.
    untold: Vec<String>,
    /// The failures that a page was given to show, until it has confirmed that it did.
    in_pages: HashMap<FailureId, InPage>,
    last_failure: FailureId,
    phase: Phase,
}

/// Names a failure that a page is to show.
pub type FailureId = u64;

#[derive(Debug)]
struct InPage {
    /// The label of the dashboard window.
    page: String,
    text: String,
    told: Message,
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
    /// The label of the dashboard window whose page the click was made in, while that page is there.
    page: Option<String>,
    /// Cancelled when the request is taken back.
    withdrawn: CancellationToken,
    /// Cancelled when the request is taken back or has ended. A child of `withdrawn`.
    over: CancellationToken,
    /// Whether an Unblock that withdrew the request has succeeded.
    unblocked: bool,
    stage: Stage,
    /// Whether somebody still acts on the request. One that was dropped while the bridge may still have to read it is
    /// kept for an Unblock to name, and nothing waits for it.
    live: bool,
}

#[derive(Debug)]
enum Stage {
    /// A page of the dashboard recorded the click, and has not asked for the request to be sent yet.
    Unclaimed(Earlier),
    /// The app has it. The bridge has nothing of it to read.
    Held,
    /// As [`Held`](Self::Held), and what comes next is the person's to answer.
    Asking,
    /// The elevated helper is to send it. It has not, unless [`Handover::take_back`] fails.
    WithHelper(Arc<Handover>),
    /// The bridge may still have to read it.
    LetOut,
}

/// The requests open at the click that the new one waits for.
#[derive(Debug, Default)]
struct Earlier {
    /// Each is cancelled when its Unblock ends.
    unblocks: Vec<CancellationToken>,
    /// See [`Entry::over`].
    changes: Vec<CancellationToken>,
}

/// What an [`Entry`] is a request for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Connect,
    LockdownOn,
    LockdownOff,
    Change(Change),
    /// The installation of an update.
    Update,
}

/// A change of what Hole keeps for the person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// Of the system-wide settings.
    Settings,
    /// Of the system-wide settings, from a file.
    Import,
    Theme,
}

/// Where a [`Change`] is kept. Changes of one store are carried out one after the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Store {
    Bridge,
    Account,
}

impl Change {
    fn store(self) -> Store {
        match self {
            Self::Settings => Store::Bridge,
            Self::Import => Store::Bridge,
            Self::Theme => Store::Account,
        }
    }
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
            Self::Change(_) => false,
            Self::Update => false,
        }
    }

    /// The store whose changes the request waits for, if they were made before it.
    fn comes_after_changes_of(self) -> Option<Store> {
        match self {
            // The bridge connects to what its settings say.
            Self::Connect => Some(Store::Bridge),
            Self::LockdownOn => None,
            Self::LockdownOff => None,
            Self::Change(change) => Some(change.store()),
            Self::Update => None,
        }
    }

    fn changes(self) -> Option<Store> {
        match self {
            Self::Connect => None,
            Self::LockdownOn => None,
            Self::LockdownOff => None,
            Self::Change(change) => Some(change.store()),
            Self::Update => None,
        }
    }

    /// What the person is told of a request that was taken back for an Exit, by an app that stays after all.
    fn not_carried_out(self) -> &'static str {
        match self {
            Self::Connect => "The connect was cancelled.",
            Self::LockdownOn => "Lockdown was not turned on.",
            Self::LockdownOff => "Lockdown was not turned off.",
            Self::Change(Change::Settings) => "A change of the settings was not saved.",
            Self::Change(Change::Import) => "A file was not imported.",
            Self::Change(Change::Theme) => "The theme was not saved.",
            Self::Update => "The update was not installed.",
        }
    }

    fn at_exit(self, stage: &Stage) -> AtExit {
        match self {
            Self::Connect => AtExit::TakenBack,
            Self::LockdownOn => AtExit::WaitedFor,
            Self::LockdownOff => AtExit::WaitedFor,
            Self::Change(_) => match stage {
                Stage::Unclaimed(_) => unreachable!("the app has a change from the click on"),
                Stage::Held => AtExit::WaitedFor,
                // The person may never answer.
                Stage::Asking => AtExit::TakenBack,
                Stage::WithHelper(_) => AtExit::TakenBack,
                Stage::LetOut => AtExit::WaitedFor,
            },
            // Hole offers it again at its next start.
            Self::Update => match stage {
                Stage::Unclaimed(_) => unreachable!("the app has an update from the click on"),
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
pub struct Ticket {
    asks: Asks,
    id: AttemptId,
    withdrawn: CancellationToken,
    earlier: Earlier,
}

/// A Connect or a change of Lockdown the person asked for. Only this can send one. Dropped, it ends its entry, unless the
/// request may still arrive.
#[derive(Debug)]
#[must_use = "dropped, it ends what the person asked for"]
pub struct Asked {
    ticket: Ticket,
    ask: Ask,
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

/// What an Exit took back or kept to itself before it was given up: the app stays, so the person is told. Nobody else tells
/// of it. Hold it until they have closed the message.
#[derive(Debug)]
#[must_use = "nobody else tells the person of it"]
pub struct Untold {
    /// One sentence each.
    what: Vec<String>,
    told: Message,
}

impl Untold {
    pub fn into_message(self) -> (String, Message) {
        let mut lines: Vec<(String, usize)> = Vec::new();
        for what in self.what {
            match lines.iter_mut().find(|(line, _)| *line == what) {
                Some((_, times)) => *times += 1,
                None => lines.push((what, 1)),
            }
        }
        let mut text =
            "Hole did not exit, because something you had asked for failed. While it was about to close:\n".to_owned();
        for (what, times) in lines {
            text.push_str("\n\u{2022} ");
            text.push_str(&what);
            if times > 1 {
                text.push_str(&format!(" ({times} times)"));
            }
        }
        (text, self.told)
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
        Asked {
            ticket: self.enter(ask.kind(), id, None),
            ask,
            answered_at: None,
        }
    }

    /// As [`ask`](Self::ask), for a change of the settings. It waits for the [changes before
    /// it](AskedChange::earlier_changes_over). `page` is the label of the dashboard window it was made in.
    pub fn ask_change(&self, change: Change, page: Option<&str>) -> AskedChange {
        AskedChange(self.enter(Kind::Change(change), AttemptId::mint(), page))
    }

    /// As [`ask`](Self::ask), where the person chooses to install an update.
    pub fn ask_update(&self) -> AskedUpdate {
        AskedUpdate(self.enter(Kind::Update, AttemptId::mint(), None))
    }

    fn enter(&self, kind: Kind, id: AttemptId, page: Option<&str>) -> Ticket {
        let (withdrawn, earlier) = self.change(|registry| {
            let earlier = registry.earlier(kind);
            (registry.enter(id.clone(), kind, page, Stage::Held), earlier)
        });
        self.ticket(id, withdrawn, earlier)
    }

    /// As [`ask`](Self::ask), for a Connect clicked in the dashboard window `window`, which [claims](Self::claim) it by `id`.
    pub fn ask_in_window(&self, id: AttemptId, window: &str) {
        self.change(|registry| {
            let earlier = registry.earlier(Kind::Connect);
            let withdrawn = registry.enter(id.clone(), Kind::Connect, Some(window), Stage::Unclaimed(earlier));
            if withdrawn.is_cancelled() {
                registry.entries.remove(&id);
            }
        });
    }

    /// The Connect a dashboard asked for. `None` if it was withdrawn since.
    pub fn claim(&self, id: &AttemptId) -> Option<Asked> {
        let (withdrawn, earlier) = self.change(|registry| {
            let entry = registry.entries.get_mut(id)?;
            match std::mem::replace(&mut entry.stage, Stage::Held) {
                Stage::Unclaimed(earlier) => Some((entry.withdrawn.clone(), earlier)),
                taken @ (Stage::Held | Stage::Asking | Stage::WithHelper(_) | Stage::LetOut) => {
                    debug_assert!(false, "a dashboard sends a request once");
                    entry.stage = taken;
                    None
                }
            }
        })?;
        Some(Asked {
            ticket: self.ticket(id.clone(), withdrawn, earlier),
            ask: Ask::Connect,
            answered_at: None,
        })
    }

    /// The page in the dashboard window `window` is gone. The Connects it will not [claim](Self::claim) any more end. What
    /// the app has goes on. Answers the failures that the page has not [confirmed](Self::take_from_page): the person is to
    /// be told of them now.
    #[must_use = "nobody else tells the person of them"]
    pub fn page_gone(&self, window: &str) -> Vec<(String, Message)> {
        self.change(|registry| {
            registry.entries.retain(|_, entry| {
                if entry.page.as_deref() != Some(window) {
                    return true;
                }
                entry.page = None;
                !matches!(entry.stage, Stage::Unclaimed(_))
            });
            let untold = registry.in_pages.extract_if(|_, failure| failure.page == window);
            let mut untold: Vec<_> = untold.collect();
            untold.sort_by_key(|(id, _)| *id);
            untold
                .into_iter()
                .map(|(_, failure)| (failure.text, failure.told))
                .collect()
        })
    }

    /// The failure `id` is not the page's to show any more. Once the page has shown it, drop the answer; if it cannot be
    /// given to the page, show it. `None` if the page has gone before that.
    pub fn take_from_page(&self, id: FailureId) -> Option<(String, Message)> {
        let failure = self.change(|registry| registry.in_pages.remove(&id))?;
        Some((failure.text, failure.told))
    }

    /// Leaves it to the page in the dashboard window `page`, which has just called, to show `text`. It is no failure of a
    /// request.
    pub fn tell_in_page(&self, page: &str, text: &str) -> FailureId {
        let told = self.tell();
        self.change(|registry| registry.give_to_page(page.to_owned(), text, told))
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
                    !matches!(entry.stage, Stage::Unclaimed(_))
                });
                registry.unblocks.retain(|unblock| !unblock.is_cancelled());
                registry.unblocks.push(open.clone());
            } else {
                registry.untold.push("The network was not unblocked.".to_owned());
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
            let untold = &mut registry.untold;
            registry.entries.retain(|id, entry| {
                match entry.meet_exit(untold) {
                    AtExit::TakenBack => {}
                    AtExit::WaitedFor => return true,
                }
                match entry.stage {
                    Stage::Unclaimed(_) => return false,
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
    ///
    /// Answers what they did, and what the person is to be told of an Exit that was given up.
    pub async fn exit_ended<T>(&self, given_up: impl FnOnce() -> T, goes: impl FnOnce() -> T) -> (T, Option<Untold>) {
        loop {
            // Before the look, so that no change after it is missed.
            let changed = self.0.changed.notified();
            {
                let mut registry = self.registry();
                match registry.phase {
                    Phase::Exiting { failed: true } => {
                        registry.phase = Phase::Taking;
                        return (given_up(), self.untold(&mut registry));
                    }
                    Phase::Exiting { failed: false } if registry.exit_waits() => {}
                    Phase::Exiting { failed: false } => {
                        registry.phase = Phase::Gone;
                        return (goes(), None);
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
                Stage::Unclaimed(_) => {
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

    fn untold(&self, registry: &mut Registry) -> Option<Untold> {
        let what = std::mem::take(&mut registry.untold);
        if what.is_empty() {
            return None;
        }
        registry.messages += 1;
        let told = Message {
            asks: self.clone(),
            ends_exit: false,
        };
        Some(Untold { what, told })
    }

    fn ticket(&self, id: AttemptId, withdrawn: CancellationToken, earlier: Earlier) -> Ticket {
        Ticket {
            asks: self.clone(),
            id,
            withdrawn,
            earlier,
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
    fn enter(&mut self, id: AttemptId, kind: Kind, page: Option<&str>, stage: Stage) -> CancellationToken {
        let withdrawn = click_token();
        let mut entry = Entry {
            kind,
            page: page.map(str::to_owned),
            over: withdrawn.child_token(),
            withdrawn: withdrawn.clone(),
            unblocked: false,
            stage,
            live: true,
        };
        if !self.phase.takes_requests() {
            tracing::info!(?kind, "the app is going: this is not carried out");
            entry.take_back(&mut self.untold);
        }
        if self.phase.is_exiting() {
            entry.meet_exit(&mut self.untold);
        }
        let before = self.entries.insert(id, entry);
        debug_assert!(before.is_none(), "an attempt id is used once");
        withdrawn
    }

    /// What a request of this `kind` asked for now waits for: the open Unblocks that would have taken it back, and the
    /// open changes it comes after.
    fn earlier(&mut self, kind: Kind) -> Earlier {
        self.unblocks.retain(|unblock| !unblock.is_cancelled());
        let unblocks = if kind.ends_at_unblock() {
            self.unblocks.clone()
        } else {
            Vec::new()
        };
        let Some(store) = kind.comes_after_changes_of() else {
            return Earlier {
                unblocks,
                changes: Vec::new(),
            };
        };
        let entries = self.entries.values();
        let changes = entries.filter(|entry| entry.kind.changes() == Some(store));
        Earlier {
            unblocks,
            changes: changes.map(|entry| entry.over.clone()).collect(),
        }
    }

    fn give_to_page(&mut self, page: String, text: &str, told: Message) -> FailureId {
        self.last_failure += 1;
        let text = text.to_owned();
        self.in_pages.insert(self.last_failure, InPage { page, text, told });
        self.last_failure
    }

    fn set_stage(&mut self, id: &AttemptId, stage: Stage) {
        let exiting = self.phase.is_exiting();
        let entry = self.entries.get_mut(id).expect("held");
        entry.stage = stage;
        if exiting {
            entry.meet_exit(&mut self.untold);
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
    fn meet_exit(&mut self, untold: &mut Vec<String>) -> AtExit {
        match self.kind.at_exit(&self.stage) {
            AtExit::TakenBack => {}
            AtExit::WaitedFor => return AtExit::WaitedFor,
        }
        if !self.take_from_helper() && self.kind.at_exit(&self.stage) == AtExit::WaitedFor {
            return AtExit::WaitedFor;
        }
        self.take_back(untold);
        AtExit::TakenBack
    }

    /// The app is to go. What is not carried out for that is told if it stays after all.
    fn take_back(&mut self, untold: &mut Vec<String>) {
        if self.live && !self.withdrawn.is_cancelled() {
            untold.push(self.kind.not_carried_out().to_owned());
        }
        self.withdrawn.cancel();
    }
}

impl Ticket {
    pub(crate) async fn withdrawn(&self) {
        self.withdrawn.cancelled().await;
    }

    pub(crate) fn is_withdrawn(&self) -> bool {
        self.withdrawn.is_cancelled()
    }

    async fn earlier_changes_over(&self) {
        for change in &self.earlier.changes {
            change.cancelled().await;
        }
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
                Stage::Unclaimed(_) => unreachable!("a ticket is of a claimed request"),
                // `hand_over` and `let_out` come after the mark and replace it, and a change is not marked again before
                // this.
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
            entry.over.cancel();
            match entry.stage {
                Stage::Unclaimed(_) => debug_assert!(false, "a ticket is of a claimed request"),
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
        for unblock in &self.ticket.earlier.unblocks {
            unblock.cancelled().await;
        }
    }

    /// Returns once every change of the system-wide settings made before the person asked is over.
    pub async fn earlier_changes_over(&self) {
        self.ticket.earlier_changes_over().await;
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
    pub fn asks(&self) -> &Asks {
        &self.0.asks
    }

    /// Returns once an Exit has taken the change back.
    pub async fn withdrawn(&self) {
        self.0.withdrawn().await;
    }

    pub fn is_withdrawn(&self) -> bool {
        self.0.is_withdrawn()
    }

    /// Returns once every change made before this one, of what this one changes, has ended or was taken back. Whether this
    /// one was taken back meanwhile is to be looked at then.
    pub async fn earlier_changes_over(&self) {
        self.0.earlier_changes_over().await;
    }

    /// Leaves it to the page that the change was made in to show `text`, unless that page is gone, in one step with its
    /// end. Gives `told` back if it is, or if the change was made outside the dashboard.
    pub fn tell_in_page(&self, text: &str, told: Message) -> Result<FailureId, Message> {
        self.0.asks.change(|registry| {
            let page = registry.entries.get(&self.0.id).expect("held").page.clone();
            match page {
                Some(page) => Ok(registry.give_to_page(page, text, told)),
                None => Err(told),
            }
        })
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

    /// The update has ended. `failed` is what the person is to be told if it failed. Answers with the message when they
    /// are to be told now: an Exit under way does not wait for them, and what failed is told when that Exit is given up.
    pub fn came_back(self, failed: Option<&str>) -> Option<Message> {
        let Ticket { asks, id, .. } = &self.0;
        asks.change(|registry| {
            registry.entries.remove(id);
            let failed = failed?;
            if self.0.is_withdrawn() {
                return None;
            }
            if registry.phase.is_exiting() {
                registry.untold.push(failed.to_owned());
                return None;
            }
            registry.messages += 1;
            Some(Message {
                asks: asks.clone(),
                ends_exit: false,
            })
        })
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
