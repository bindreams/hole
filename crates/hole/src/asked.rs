//! What the person has asked for, from the click on. A Connect, a change of Lockdown or of the settings, and an update
//! are each an entry here until they are answered or can no longer reach the bridge. What the person asks for later acts
//! on the entries it finds, in one step under the registry's lock: an Unblock withdraws those that
//! [`Kind::ends_at_unblock`], a Disconnect every Connect, and any other request [waits for](Kind::waits_for) the earlier
//! ones whose effect it could undo. So the clicks take effect in the order they were made, however long each one waits. An
//! Unblock and a Disconnect wait for nothing: they are the way out.
//!
//! A request that waits for an administrator's permission is in a file by then. It is taken back together with its entry,
//! in one step, unless the elevated helper has it: then it is a request the bridge may have.
//!
//! An Exit withdraws the entries that are [`AtExit::TakenBack`], also those asked for once it has begun, and waits for
//! the end of every other one and of every Unblock. One that waits behind a Disconnect which an administrator has to
//! allow is taken back too, since the person may never answer. The Exit ends in one step with the last of them, and
//! nothing is taken after that. If one of them has failed, the Exit is given up instead, so that the person can be told.
//! What it had taken back by then is told with that ([`Untold`]). A Disconnect under way is [left to the
//! Exit](OpenDisconnect::is_left_to_an_exit), whose Stop does the same.
//!
//! Whether this app connects or disconnects follows from the entries too ([`Registry::own_request`]), and so does that one
//! of them has failed: it ended, and nobody had taken it back or [settled](Asked::settle) it. Each step of the registry
//! shows both in the [`ProxyStateCell`], which the tray and the dashboards render.
//!
//! Locks are taken in this order: `BridgeLink::seen`, the registry, the cell.

use hole_common::attempt_id::AttemptId;
use hole_common::protocol::{BridgeRequest, BridgeResponse, SessionSource};
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::{watch, Notify};
use tokio_util::sync::CancellationToken;

use crate::bridge_client::{ClientError, SendFailureKind};
use crate::handover::Handover;
use crate::state::{OwnChange, OwnRequest, ProxyStateCell};
use crate::toggle::ToggleResult;

mod starts;

use starts::ClaimedStarts;
pub(crate) use starts::StartClaim;
pub use starts::Starts;

/// Every request of the app that has not ended.
#[derive(Debug, Clone, Default)]
pub struct Asks(Arc<Shared>);

#[derive(Debug, Default)]
struct Shared {
    registry: Mutex<Registry>,
    /// Notified after each change of the registry.
    changed: Notify,
    /// Where [`Registry::own_request`] and [`Registry::failed`] are shown.
    cell: ProxyStateCell,
}

#[derive(Debug, Default)]
pub(crate) struct Registry {
    entries: HashMap<AttemptId, Entry>,
    /// Each is cancelled when its Unblock ends.
    unblocks: Vec<CancellationToken>,
    /// The Disconnect under way.
    disconnect: Option<Disconnect>,
    /// What has failed in this step, until the cell shows it.
    failed: Option<OwnChange>,
    /// How many failures the person is being told of. See [`Message`].
    messages: usize,
    /// See [`Untold`]. Dropped with an app that goes.
    untold: Vec<String>,
    /// The failures that a page was given to show, until it has confirmed that it did.
    in_pages: HashMap<FailureId, InPage>,
    last_failure: FailureId,
    starts: ClaimedStarts,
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
        /// Whether the Exit is to send its Stop: it has sent none, or a start was [claimed](Starts::claim) since it began
        /// to send the last one.
        stop_owed: bool,
        /// Whether a Disconnect has ended as [left to the Exit](OpenDisconnect::is_left_to_an_exit).
        has_a_disconnect: bool,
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
    request: Request,
    /// The label of the dashboard window whose page the change was made in, while that page is there.
    page: Option<String>,
    /// Cancelled when the request is taken back.
    withdrawn: CancellationToken,
    /// Cancelled when the request can have no more effect of its own: it has ended, or was taken back before its send
    /// began.
    over: CancellationToken,
    /// Whether a Disconnect withdrew the request.
    disconnected: bool,
    /// Whether that Disconnect has been carried out.
    stopped: bool,
    /// See [`Asked::settle`].
    settled: bool,
    /// Whether somebody still acts on the request. One that was dropped while the bridge may still have to read it is
    /// kept for an Unblock or a Disconnect to name, and nothing waits for it.
    live: bool,
}

#[derive(Debug)]
struct Disconnect {
    /// Cancelled when it has ended.
    over: CancellationToken,
    ended: watch::Receiver<Option<ToggleResult>>,
    /// Whether it goes on only once the person has answered. They may never do that.
    asks_the_person: bool,
    /// See [`OpenDisconnect::is_left_to_an_exit`].
    left_to_an_exit: bool,
    /// The requests that wait for it. The app has them until it is over.
    behind: Vec<AttemptId>,
}

/// What an [`Entry`] asks for, and how far it has come.
#[derive(Debug)]
enum Request {
    Ask(Ask, Stage),
    Change(Change, ChangeStage),
    Update(UpdateStage),
}

/// Of a request that the app or the elevated helper sends.
#[derive(Debug)]
enum Stage {
    /// The app has it. The bridge has nothing of it to read.
    Held,
    /// As [`Held`](Self::Held), and its send is under way: it waits for a connection, and maybe for the service to start.
    Sending,
    /// The elevated helper is to send it. It has not, unless [`Handover::take_back`] fails.
    WithHelper(Arc<Handover>),
    /// The bridge may still have to read it.
    LetOut,
    /// The bridge has answered it. The app may not have taken note of the answer yet.
    Answered,
}

#[derive(Debug)]
enum ChangeStage {
    /// The app has it, and what comes next is the person's to answer.
    Asking,
    Going(Stage),
}

/// Of an update, which only the app sends.
#[derive(Debug)]
enum UpdateStage {
    Held,
    LetOut,
}

/// Who has a request that was withdrawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holder {
    App,
    /// The app, in a send that will not let it out any more, and has yet to end.
    Send,
    /// Or it is on its way there.
    Bridge,
    /// Nobody: the bridge has carried it out or refused it.
    Nobody,
}

/// How far a request had come when its send, or the elevated helper, ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendEnd {
    /// It never reached the bridge, and will not.
    NotReached,
    /// The bridge may still have to read it.
    MayStillArrive,
    /// The bridge has answered it, whether or not the answer can be used.
    Answered,
}

impl SendEnd {
    pub fn of(answer: &Result<BridgeResponse, ClientError>) -> Self {
        match answer {
            Ok(_) => Self::Answered,
            Err(e) => Self::of_error(e),
        }
    }

    pub fn of_error(error: &ClientError) -> Self {
        match error {
            ClientError::WithdrawnUnsent => Self::NotReached,
            e => e.send_failure().map_or(Self::Answered, Self::of_failure),
        }
    }

    pub fn of_failure(failure: SendFailureKind) -> Self {
        match failure {
            SendFailureKind::NotReached => Self::NotReached,
            SendFailureKind::NotSent => Self::NotReached,
            SendFailureKind::Unanswered => Self::MayStillArrive,
            SendFailureKind::UnusableAnswer => Self::Answered,
        }
    }

    fn stage(self) -> Stage {
        match self {
            Self::NotReached => Stage::Held,
            Self::MayStillArrive => Stage::LetOut,
            Self::Answered => Stage::Answered,
        }
    }
}

impl Stage {
    /// Takes the request out of the elevated helper's hands, unless the helper has claimed it.
    fn take_from_helper(&mut self) -> Holder {
        match self {
            Self::Held => Holder::App,
            Self::Sending => Holder::Send,
            Self::WithHelper(handover) => {
                if handover.take_back() {
                    *self = Self::Held;
                    Holder::App
                } else {
                    *self = Self::LetOut;
                    Holder::Bridge
                }
            }
            Self::LetOut => Holder::Bridge,
            Self::Answered => Holder::Nobody,
        }
    }

    fn is_held(&self) -> bool {
        match self {
            Self::Held => true,
            Self::Sending => false,
            Self::WithHelper(_) => false,
            Self::LetOut => false,
            Self::Answered => false,
        }
    }

    fn may_be_carried_out(&self) -> bool {
        match self {
            Self::Held => false,
            Self::Sending => false,
            Self::WithHelper(_) => true,
            Self::LetOut => true,
            Self::Answered => false,
        }
    }
}

impl Request {
    fn kind(&self) -> Kind {
        match self {
            Self::Ask(ask, _) => ask.kind(),
            Self::Change(change, _) => Kind::Change(*change),
            Self::Update(_) => Kind::Update,
        }
    }

    /// See [`Stage::take_from_helper`].
    fn take_from_helper(&mut self) -> Holder {
        match self {
            Self::Ask(_, stage) => stage.take_from_helper(),
            Self::Change(_, ChangeStage::Asking) => Holder::App,
            Self::Change(_, ChangeStage::Going(stage)) => stage.take_from_helper(),
            Self::Update(UpdateStage::Held) => Holder::App,
            Self::Update(UpdateStage::LetOut) => Holder::Bridge,
        }
    }

    /// Whether the app has the request.
    fn is_held(&self) -> bool {
        match self {
            Self::Ask(_, stage) => stage.is_held(),
            Self::Change(_, ChangeStage::Asking) => true,
            Self::Change(_, ChangeStage::Going(stage)) => stage.is_held(),
            Self::Update(UpdateStage::Held) => true,
            Self::Update(UpdateStage::LetOut) => false,
        }
    }

    /// Whether the request has left the app, and no answer has told of its end.
    fn may_be_carried_out(&self) -> bool {
        match self {
            Self::Ask(_, stage) => stage.may_be_carried_out(),
            Self::Change(_, ChangeStage::Asking) => false,
            Self::Change(_, ChangeStage::Going(stage)) => stage.may_be_carried_out(),
            Self::Update(UpdateStage::Held) => false,
            Self::Update(UpdateStage::LetOut) => true,
        }
    }

    fn is_let_out(&self) -> bool {
        match self {
            Self::Ask(_, stage) => matches!(stage, Stage::LetOut),
            Self::Change(_, stage) => matches!(stage, ChangeStage::Going(Stage::LetOut)),
            Self::Update(stage) => matches!(stage, UpdateStage::LetOut),
        }
    }

    fn at_exit(&self) -> AtExit {
        match self {
            Self::Ask(Ask::Connect, _) => AtExit::TakenBack,
            Self::Ask(Ask::LockdownOn, _) => AtExit::WaitedFor,
            Self::Ask(Ask::LockdownOff, _) => AtExit::WaitedFor,
            // The person may never answer.
            Self::Change(_, ChangeStage::Asking) => AtExit::TakenBack,
            Self::Change(_, ChangeStage::Going(stage)) => match stage {
                Stage::Held => AtExit::WaitedFor,
                Stage::Sending => AtExit::WaitedFor,
                Stage::WithHelper(_) => AtExit::TakenBack,
                Stage::LetOut => AtExit::WaitedFor,
                Stage::Answered => AtExit::WaitedFor,
            },
            // Hole offers it again at its next start.
            Self::Update(UpdateStage::Held) => AtExit::TakenBack,
            Self::Update(UpdateStage::LetOut) => AtExit::WaitedFor,
        }
    }
}

/// The requests open at the click that the new one waits for. Each is cancelled when that request is over.
#[derive(Debug, Default)]
struct Earlier(Vec<CancellationToken>);

impl Earlier {
    async fn over(&self) {
        for request in &self.0 {
            request.cancelled().await;
        }
    }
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
            // The Unblock turns it off too, unless it fails. So neither waits for the other.
            Self::LockdownOff => false,
            Self::Change(_) => false,
            Self::Update => false,
        }
    }

    /// Whether the request waits for an `earlier` one.
    fn waits_for(self, earlier: Self) -> bool {
        match self {
            Self::Connect => match earlier {
                Self::Connect => true,
                Self::LockdownOn => true,
                Self::LockdownOff => true,
                // The bridge connects to what its settings say.
                Self::Change(change) => change.store() == Store::Bridge,
                Self::Update => false,
            },
            Self::LockdownOn => earlier.changes_the_network(),
            Self::LockdownOff => earlier.changes_the_network(),
            Self::Change(change) => match earlier {
                Self::Connect => false,
                Self::LockdownOn => false,
                Self::LockdownOff => false,
                Self::Change(earlier) => earlier.store() == change.store(),
                Self::Update => false,
            },
            Self::Update => false,
        }
    }

    /// Whether the request changes the connection or Lockdown.
    fn changes_the_network(self) -> bool {
        match self {
            Self::Connect => true,
            Self::LockdownOn => true,
            Self::LockdownOff => true,
            Self::Change(_) => false,
            Self::Update => false,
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
}

/// The app's hold on one entry. Dropped, it ends the entry, unless the request may still arrive.
#[derive(Debug)]
struct Hold {
    asks: Asks,
    id: AttemptId,
    withdrawn: CancellationToken,
    earlier: Earlier,
}

/// The [`Hold`] on a request that the elevated helper can send.
#[derive(Debug)]
pub struct Ticket {
    hold: Hold,
    what: Sendable,
}

#[derive(Debug, Clone, Copy)]
enum Sendable {
    Ask(Ask),
    Change(Change),
}

impl Sendable {
    fn at(self, stage: Stage) -> Request {
        match self {
            Self::Ask(ask) => Request::Ask(ask, stage),
            Self::Change(change) => Request::Change(change, ChangeStage::Going(stage)),
        }
    }
}

/// A Connect or a change of Lockdown the person asked for. Only this can send one. Dropped, it ends its entry, unless the
/// request may still arrive.
#[derive(Debug)]
#[must_use = "dropped, it ends what the person asked for"]
pub struct Asked {
    ticket: Ticket,
    ask: Ask,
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

/// A Disconnect the person asked for. It has withdrawn the Connects before it.
#[derive(Debug)]
#[must_use = "it has withdrawn the requests before it, and is not sent yet"]
pub enum AskedDisconnect {
    /// For [`BridgeLink::stop`](crate::state::BridgeLink::stop) to send.
    Sent(OpenDisconnect),
    /// One is under way, and this is the same one.
    Joined(JoinedDisconnect),
    /// The app was going when the person asked.
    NotTaken,
}

/// A Disconnect to send. It is open until it [ends](Self::end) or is dropped.
#[derive(Debug)]
#[must_use = "dropped, it ends the disconnect"]
pub struct OpenDisconnect {
    asks: Asks,
    let_out: Vec<AttemptId>,
    /// See [`Self::is_done_after`].
    done_without_the_bridge: DoneWithoutTheBridge,
    over: CancellationToken,
    /// For those who join it.
    ends: watch::Sender<Option<ToggleResult>>,
    result: Option<ToggleResult>,
}

/// When a Disconnect has done what was asked although its Stop did not get to the bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DoneWithoutTheBridge {
    /// It took back more than what was still in the app, or the app knew of something that a Stop ends.
    Never,
    /// The app did not know what the bridge does, which may be to connect.
    IfNoneRuns,
    /// The bridge had told of nothing that a Stop ends.
    IfNotReached,
}

#[derive(Debug)]
pub struct JoinedDisconnect(watch::Receiver<Option<ToggleResult>>);

/// A change of the settings the person made. It is open until it is dropped: keep it until a failure has been
/// [recorded](Self::failed).
#[derive(Debug)]
#[must_use = "dropped, it ends the change"]
pub struct AskedChange(Ticket, Change);

/// An update the person chose to install.
#[derive(Debug)]
#[must_use = "dropped, it ends the update"]
pub struct AskedUpdate(Hold);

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

impl Asks {
    /// What this app does to the connection is shown in `cell`.
    pub fn shown_in(cell: ProxyStateCell) -> Self {
        Self(Arc::new(Shared {
            cell,
            ..Shared::default()
        }))
    }

    /// Take this where the person asks, before anything is awaited or spawned.
    pub fn ask(&self, ask: Ask) -> Asked {
        self.ask_with_id(ask, AttemptId::mint())
    }

    fn ask_with_id(&self, ask: Ask, id: AttemptId) -> Asked {
        Asked {
            ticket: self.ticket(Sendable::Ask(ask), id, None),
            ask,
        }
    }

    /// As [`ask`](Self::ask), for a change of the settings. It waits for the [changes before
    /// it](AskedChange::earlier_changes_over). `page` is the label of the dashboard window it was made in.
    pub fn ask_change(&self, change: Change, page: Option<&str>) -> AskedChange {
        AskedChange(self.ticket(Sendable::Change(change), AttemptId::mint(), page), change)
    }

    /// As [`ask`](Self::ask), where the person chooses to install an update.
    pub fn ask_update(&self) -> AskedUpdate {
        AskedUpdate(self.enter(Request::Update(UpdateStage::Held), AttemptId::mint(), None))
    }

    fn ticket(&self, what: Sendable, id: AttemptId, page: Option<&str>) -> Ticket {
        let hold = self.enter(what.at(Stage::Held), id, page);
        Ticket { hold, what }
    }

    fn enter(&self, request: Request, id: AttemptId, page: Option<&str>) -> Hold {
        let (withdrawn, earlier) = self.change(|registry| {
            let earlier = registry.earlier(request.kind());
            (registry.enter(id.clone(), request, page), earlier)
        });
        Hold {
            asks: self.clone(),
            id,
            withdrawn,
            earlier,
        }
    }

    /// The page in the dashboard window `window` is gone. What it asked for goes on. Answers the failures that the page has
    /// not [confirmed](Self::take_from_page): the person is to be told of them now.
    #[must_use = "nobody else tells the person of them"]
    pub fn page_gone(&self, window: &str) -> Vec<(String, Message)> {
        self.change(|registry| {
            for entry in registry.entries.values_mut() {
                entry.page.take_if(|page| page == window);
            }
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
                for (id, entry) in &mut registry.entries {
                    if entry.request.kind().ends_at_unblock() {
                        supersedes.push(id.clone());
                        entry.withdraw();
                    }
                }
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

    /// Withdraw every Connect. Take this where the person asks, as [`ask`](Self::ask).
    pub fn ask_disconnect(&self) -> AskedDisconnect {
        self.change(|registry| {
            if !registry.phase.takes_requests() {
                registry.untold.push("Hole did not disconnect.".to_owned());
                return AskedDisconnect::NotTaken;
            }
            let mut takes_back = false;
            let mut all_held = true;
            let mut let_out = Vec::new();
            for (id, entry) in &mut registry.entries {
                if entry.request.kind() != Kind::Connect {
                    continue;
                }
                entry.disconnected = true;
                takes_back |= !entry.withdrawn.is_cancelled();
                match entry.withdraw() {
                    Holder::App => {}
                    Holder::Send => {}
                    Holder::Bridge => {
                        all_held = false;
                        let_out.push(id.clone());
                    }
                    Holder::Nobody => all_held = false,
                }
            }
            if let Some(disconnect) = &registry.disconnect {
                // Each Connect let out came before it, so its Stop names them.
                return AskedDisconnect::Joined(JoinedDisconnect(disconnect.ended.clone()));
            }
            let snapshot = self.0.cell.snapshot();
            let done_without_the_bridge = match takes_back && all_held && !snapshot.has_what_a_stop_ends() {
                false => DoneWithoutTheBridge::Never,
                true if snapshot.bridge.is_untold() => DoneWithoutTheBridge::IfNoneRuns,
                true => DoneWithoutTheBridge::IfNotReached,
            };
            let over = click_token();
            let (ends, ended) = watch::channel(None);
            registry.disconnect = Some(Disconnect {
                over: over.clone(),
                ended,
                asks_the_person: false,
                left_to_an_exit: registry.phase.is_exiting(),
                behind: Vec::new(),
            });
            AskedDisconnect::Sent(OpenDisconnect {
                asks: self.clone(),
                let_out,
                done_without_the_bridge,
                over,
                ends,
                result: None,
            })
        })
    }

    /// Runs `commit`, which commits to the cell what the bridge answered, in one step with the registry. It gets what this
    /// app does to the connection from then on: a request that is `settled` is [no longer](Asked::settle) part of it.
    pub(crate) fn commit<T>(
        &self,
        settled: Option<&Asked>,
        commit: impl FnOnce(&mut Registry, Option<OwnRequest>) -> T,
    ) -> T {
        self.change(|registry| {
            if let Some(asked) = settled {
                registry.settle(&asked.ticket.hold.id);
            }
            let own = registry.own_request();
            commit(registry, own)
        })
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
            registry.phase = Phase::Exiting {
                failed: false,
                stop_owed: true,
                has_a_disconnect: false,
            };
            begun();
            if let Some(disconnect) = &mut registry.disconnect {
                disconnect.left_to_an_exit = true;
            }
            let mut let_out = Vec::new();
            for (id, entry) in &mut registry.entries {
                match entry.meet_exit(&mut registry.untold) {
                    ExitMeeting::TakenBack(Holder::App) => {}
                    ExitMeeting::TakenBack(Holder::Send) => {}
                    ExitMeeting::TakenBack(Holder::Bridge) => let_out.push(id.clone()),
                    ExitMeeting::TakenBack(Holder::Nobody) => {}
                    ExitMeeting::WaitedFor => {}
                }
            }
            Some(let_out)
        })
    }

    /// Returns once the Exit has ended. `stop` sends its Stop, and answers whether the bridge has carried that out. It runs
    /// at once, since a request that the Exit waits for may itself wait for what the Stop ends. It runs again after each
    /// start that such a request [claims](Starts::claim): the bridge that comes up may connect by itself.
    ///
    /// As soon as a request it waited for has failed it is given up: the app takes requests as before, and `given_up` runs.
    /// Once nothing it waits for is open nothing more is taken, and `goes` runs.
    ///
    /// Answers what they did, and what the person is to be told of an Exit that was given up.
    pub async fn exit_ended<T, S: Future<Output = bool>>(
        &self,
        mut stop: impl FnMut() -> S,
        given_up: impl FnOnce() -> T,
        goes: impl FnOnce() -> T,
    ) -> (T, Option<Untold>) {
        let mut is_stopped = false;
        loop {
            // Before the look, so that no change after it is missed.
            let changed = self.0.changed.notified();
            let stops = {
                let mut registry = self.registry();
                let Phase::Exiting {
                    failed,
                    stop_owed,
                    has_a_disconnect,
                } = &mut registry.phase
                else {
                    unreachable!("an Exit ends once, and nothing overtakes it");
                };
                let (failed, stops, has_a_disconnect) = (*failed, std::mem::take(stop_owed), *has_a_disconnect);
                if !stops && failed {
                    registry.phase = Phase::Taking;
                    if !is_stopped {
                        registry.take_disconnect_back(has_a_disconnect);
                    }
                    return (given_up(), self.untold(&mut registry));
                }
                if !stops && !registry.exit_waits() {
                    registry.phase = Phase::Gone;
                    return (goes(), None);
                }
                stops
            };
            match stops {
                true => is_stopped = stop().await,
                false => changed.await,
            }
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

    /// The person is told that a request has failed. Call it before the request ends: an Exit that waits for it is then
    /// given up.
    fn fail(&self) -> Message {
        let ends_exit = self.change(|registry| {
            registry.messages += 1;
            let Phase::Exiting { failed, .. } = &mut registry.phase else {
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

    fn registry(&self) -> MutexGuard<'_, Registry> {
        self.0.registry.lock().expect("nothing panics under it")
    }

    fn change<T>(&self, change: impl FnOnce(&mut Registry) -> T) -> T {
        let result = {
            let mut registry = self.registry();
            let result = change(&mut registry);
            if registry.phase.is_exiting() {
                registry.take_back_behind_the_person();
            }
            self.0
                .cell
                .show_own_request(registry.own_request(), registry.failed.take());
            result
        };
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
    fn enter(&mut self, id: AttemptId, request: Request, page: Option<&str>) -> CancellationToken {
        let withdrawn = click_token();
        let kind = request.kind();
        let mut entry = Entry {
            request,
            page: page.map(str::to_owned),
            withdrawn: withdrawn.clone(),
            over: click_token(),
            disconnected: false,
            stopped: false,
            settled: false,
            live: true,
        };
        if !self.phase.takes_requests() {
            tracing::info!(request = ?entry.request, "the app is going: this is not carried out");
            entry.take_back(&mut self.untold);
        }
        if self.phase.is_exiting() {
            entry.meet_exit(&mut self.untold);
        }
        // It waits for it: see `earlier`.
        if let Some(disconnect) = self.disconnect.as_mut().filter(|_| kind.changes_the_network()) {
            disconnect.behind.push(id.clone());
        }
        let before = self.entries.insert(id, entry);
        debug_assert!(before.is_none(), "an attempt id is used once");
        withdrawn
    }

    /// An Exit under way takes back what waits behind a Disconnect that waits for the person.
    fn take_back_behind_the_person(&mut self) {
        let Some(disconnect) = self.disconnect.as_ref().filter(|disconnect| disconnect.asks_the_person) else {
            return;
        };
        for id in &disconnect.behind {
            if let Some(entry) = self.entries.get_mut(id) {
                entry.take_back(&mut self.untold);
            }
        }
    }

    /// An Exit is given up, and its Stop was not carried out. So the Disconnect under way is not left to it any more. If
    /// one `has_ended` that was, the person is to be told.
    fn take_disconnect_back(&mut self, has_ended: bool) {
        if let Some(disconnect) = &mut self.disconnect {
            disconnect.left_to_an_exit = false;
        }
        if has_ended {
            self.untold.push("The disconnect was not completed.".to_owned());
        }
    }

    /// What a request of this `kind` asked for now waits for: the open Unblocks that would have taken it back, the
    /// Disconnect under way, and the open requests that it [waits for](Kind::waits_for).
    fn earlier(&mut self, kind: Kind) -> Earlier {
        self.unblocks.retain(|unblock| !unblock.is_cancelled());
        let unblocks = self.unblocks.iter().filter(|_| kind.ends_at_unblock());
        let disconnect = self.disconnect.iter().filter(|_| kind.changes_the_network());
        let entries = self.entries.values();
        let entries = entries.filter(|entry| entry.live && kind.waits_for(entry.request.kind()));
        let earlier = unblocks
            .chain(disconnect.map(|disconnect| &disconnect.over))
            .chain(entries.map(|entry| &entry.over));
        Earlier(earlier.cloned().collect())
    }

    /// What this app is doing to the connection: what the person asked for last, or what they took back and the bridge
    /// still has.
    pub(crate) fn own_request(&self) -> Option<OwnRequest> {
        let connects = || {
            let entries = self.entries.values();
            entries.filter(|entry| entry.live && !entry.settled && entry.request.kind() == Kind::Connect)
        };
        // After a Disconnect that was carried out it has no effect.
        let is_out = connects().any(|entry| entry.request.may_be_carried_out() && !entry.stopped);
        // A Disconnect has withdrawn the Connects before it.
        let is_asked = connects().any(|entry| !entry.withdrawn.is_cancelled());
        match (is_asked, self.disconnect.is_some(), is_out) {
            (true, _, true) => Some(OwnRequest::Connect),
            (true, _, false) => Some(OwnRequest::ConnectNotOut),
            (false, true, true) => Some(OwnRequest::DisconnectOverConnect),
            (false, true, false) => Some(OwnRequest::Disconnect),
            (false, false, true) => Some(OwnRequest::Connect),
            (false, false, false) => None,
        }
    }

    /// A Disconnect has been carried out.
    pub(crate) fn disconnect_carried_out(&mut self) {
        for entry in self.entries.values_mut() {
            entry.stopped |= entry.disconnected;
        }
    }

    /// Whether a Disconnect that took `asked` back has been carried out. Its Stop names the request, which can have no
    /// effect at the bridge after that.
    pub(crate) fn is_stopped(&self, asked: &Asked) -> bool {
        self.entry(&asked.ticket.hold.id).stopped
    }

    fn settle(&mut self, id: &AttemptId) {
        self.entries.get_mut(id).expect("held").settled = true;
    }

    fn entry(&self, id: &AttemptId) -> &Entry {
        self.entries.get(id).expect("held")
    }

    fn give_to_page(&mut self, page: String, text: &str, told: Message) -> FailureId {
        self.last_failure += 1;
        let text = text.to_owned();
        self.in_pages.insert(self.last_failure, InPage { page, text, told });
        self.last_failure
    }

    fn set(&mut self, id: &AttemptId, request: Request) {
        let exiting = self.phase.is_exiting();
        let entry = self.entries.get_mut(id).expect("held");
        entry.request = request;
        if exiting {
            entry.meet_exit(&mut self.untold);
        }
    }

    fn exit_waits(&self) -> bool {
        let entry_waits = |entry: &Entry| {
            entry.live && !entry.withdrawn.is_cancelled() && entry.request.at_exit() == AtExit::WaitedFor
        };
        self.is_unblock_open() || self.entries.values().any(entry_waits)
    }

    fn is_any_open(&self) -> bool {
        let is_entry_open = self.entries.values().any(|entry| entry.live);
        self.messages > 0 || self.is_unblock_open() || self.disconnect.is_some() || is_entry_open
    }

    fn is_unblock_open(&self) -> bool {
        self.unblocks.iter().any(|unblock| !unblock.is_cancelled())
    }
}

/// What an Exit under way does with a request.
enum ExitMeeting {
    TakenBack(Holder),
    WaitedFor,
}

impl Entry {
    /// The person takes the request back.
    fn withdraw(&mut self) -> Holder {
        let holder = self.request.take_from_helper();
        self.withdrawn.cancel();
        match holder {
            Holder::App => self.over.cancel(),
            // What comes after it is to find the end of the send recorded.
            Holder::Send => {}
            // It takes effect until its send has ended.
            Holder::Bridge => {}
            Holder::Nobody => self.over.cancel(),
        }
        holder
    }

    fn meet_exit(&mut self, untold: &mut Vec<String>) -> ExitMeeting {
        match self.request.at_exit() {
            AtExit::TakenBack => {}
            AtExit::WaitedFor => return ExitMeeting::WaitedFor,
        }
        let holder = self.request.take_from_helper();
        if holder == Holder::Bridge && self.request.at_exit() == AtExit::WaitedFor {
            return ExitMeeting::WaitedFor;
        }
        ExitMeeting::TakenBack(self.take_back(untold))
    }

    /// The app is to go. What is not carried out for that is told if it stays after all.
    fn take_back(&mut self, untold: &mut Vec<String>) -> Holder {
        if self.live && !self.withdrawn.is_cancelled() {
            untold.push(self.request.kind().not_carried_out().to_owned());
        }
        self.withdraw()
    }
}

impl Hold {
    async fn withdrawn(&self) {
        self.withdrawn.cancelled().await;
    }

    fn is_withdrawn(&self) -> bool {
        self.withdrawn.is_cancelled()
    }

    /// Moves to `request`, which is this one at another stage, unless it has been withdrawn, or is by that.
    fn advance(&self, request: Request) -> Result<(), Withdrawn> {
        self.asks.change(|registry| {
            if self.withdrawn.is_cancelled() {
                return Err(Withdrawn);
            }
            registry.set(&self.id, request);
            if self.withdrawn.is_cancelled() {
                return Err(Withdrawn);
            }
            Ok(())
        })
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.asks.change(|registry| {
            let Some(entry) = registry.entries.get_mut(&self.id) else {
                return;
            };
            entry.over.cancel();
            let is_connect = entry.request.kind() == Kind::Connect;
            if is_connect && !entry.settled && !entry.withdrawn.is_cancelled() {
                registry.failed = Some(OwnChange::Connecting);
            }
            if entry.request.is_let_out() {
                entry.live = false;
            } else {
                registry.entries.remove(&self.id);
            }
        });
    }
}

impl Ticket {
    pub(crate) async fn withdrawn(&self) {
        self.hold.withdrawn().await;
    }

    pub(crate) fn is_withdrawn(&self) -> bool {
        self.hold.is_withdrawn()
    }

    /// The elevated helper is about to be started, to send the request as it is in `handover`. Fails if it has been
    /// withdrawn. [`came_back`](Self::came_back) ends this.
    pub(crate) fn hand_over(&self, handover: Arc<Handover>) -> Result<(), Withdrawn> {
        self.hold.advance(self.what.at(Stage::WithHelper(handover)))
    }

    /// The send, or the elevated helper, has ended so, unless the request was taken back from the helper.
    pub(crate) fn came_back(&self, end: SendEnd) {
        self.hold.asks.change(|registry| {
            if registry.entry(&self.hold.id).request.is_held() {
                return;
            }
            registry.set(&self.hold.id, self.what.at(end.stage()));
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

    /// Whether a Disconnect took the request back: a connection it still makes is ended after it.
    pub fn is_disconnected(&self) -> bool {
        let registry = self.ticket.hold.asks.registry();
        registry.entry(&self.ticket.hold.id).disconnected
    }

    /// Returns once every request made before this one that it waits for is over.
    pub async fn earlier_over(&self) {
        self.ticket.hold.earlier.over().await;
    }

    /// The request has come to its end, and has not failed: the app shows it as under way no more.
    pub fn settle(&self) {
        self.ticket
            .hold
            .asks
            .change(|registry| registry.settle(&self.ticket.hold.id));
    }

    /// The request to send. It is still in the app: [`let_out`](Self::let_out) comes before it leaves.
    pub fn request(&self) -> BridgeRequest {
        let attempt_id = self.ticket.hold.id.clone();
        match self.ask {
            Ask::Connect => BridgeRequest::Start {
                source: SessionSource::Settings,
                attempt_id,
            },
            Ask::LockdownOn => BridgeRequest::LockdownOn { attempt_id },
            Ask::LockdownOff => BridgeRequest::LockdownOff,
        }
    }

    /// Its send begins, unless it has been withdrawn. [`came_back`](Self::came_back) ends this.
    pub fn sending(&mut self) -> Result<(), Withdrawn> {
        self.ticket.hold.advance(self.ticket.what.at(Stage::Sending))
    }

    /// The request is about to leave the app, unless it has been withdrawn. [`came_back`](Self::came_back) ends this.
    pub fn let_out(&mut self) -> Result<(), Withdrawn> {
        self.ticket.hold.advance(self.ticket.what.at(Stage::LetOut))
    }

    /// For the elevated helper to send the request.
    pub(crate) fn ticket(&self) -> &Ticket {
        &self.ticket
    }

    /// The send has ended so.
    pub fn came_back(&mut self, end: SendEnd) {
        self.ticket.came_back(end);
    }

    /// The request has failed, and the person is told. An Exit that waits for it is given up.
    pub fn failed(&self) -> Message {
        self.ticket.hold.asks.fail()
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

impl OpenDisconnect {
    /// The Connects for the Stop to take back at the bridge: it may have them, or may still get them.
    pub fn let_out(&self) -> &[AttemptId] {
        &self.let_out
    }

    /// Whether it has done what was asked although its Stop, with this `answer`, did not get to the bridge.
    pub fn is_done_after(&self, answer: &Result<BridgeResponse, ClientError>) -> bool {
        match self.done_without_the_bridge {
            DoneWithoutTheBridge::Never => false,
            DoneWithoutTheBridge::IfNoneRuns => answer.as_ref().is_err_and(ClientError::is_without_a_service),
            DoneWithoutTheBridge::IfNotReached => SendEnd::of(answer) == SendEnd::NotReached,
        }
    }

    /// Whether its own Stop, with this `answer`, did not get to a bridge, and the Stop of an Exit does what was asked: one
    /// that began while this was open, or was under way when it was asked for.
    pub fn is_left_to_an_exit(&self, answer: &Result<BridgeResponse, ClientError>) -> bool {
        let is_settled = match answer {
            Ok(_) => true,
            // An administrator can still send it.
            Err(ClientError::PermissionDenied) => true,
            Err(e) => e.reached_bridge(),
        };
        if is_settled {
            return false;
        }
        self.asks.change(|registry| {
            let disconnect = registry.disconnect.as_ref();
            if !disconnect.expect("it is under way until it is dropped").left_to_an_exit {
                return false;
            }
            if let Phase::Exiting { has_a_disconnect, .. } = &mut registry.phase {
                *has_a_disconnect = true;
            }
            true
        })
    }

    /// Whether it `waits` for the person to let an administrator send it. An Exit does not wait for what waits behind it
    /// then.
    pub(crate) fn waits_for_the_person(&self, waits: bool) {
        self.asks.change(|registry| {
            let disconnect = registry
                .disconnect
                .as_mut()
                .expect("it is under way until it is dropped");
            disconnect.asks_the_person = waits;
        });
    }

    /// The Disconnect has ended with this `result`, which those who joined it get too.
    pub fn end(mut self, result: &ToggleResult) {
        self.result = Some(result.clone());
    }
}

impl Drop for OpenDisconnect {
    fn drop(&mut self) {
        self.asks.change(|registry| {
            registry.disconnect = None;
            if !matches!(self.result, Some(Ok(_))) {
                registry.failed = Some(OwnChange::Disconnecting);
            }
            self.over.cancel();
            self.ends.send_replace(self.result.take());
        });
    }
}

impl JoinedDisconnect {
    /// How the Disconnect has ended. `None` if its task broke off.
    pub async fn ended(mut self) -> Option<ToggleResult> {
        let ended = self.0.wait_for(Option::is_some).await.ok()?;
        ended.clone()
    }
}

impl AskedChange {
    pub fn asks(&self) -> &Asks {
        &self.0.hold.asks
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
        self.0.hold.earlier.over().await;
    }

    /// Leaves it to the page that the change was made in to show `text`, unless that page is gone, in one step with its
    /// end. Gives `told` back if it is, or if the change was made outside the dashboard.
    pub fn tell_in_page(&self, text: &str, told: Message) -> Result<FailureId, Message> {
        self.0.hold.asks.change(|registry| {
            let page = registry.entry(&self.0.hold.id).page.clone();
            match page {
                Some(page) => Ok(registry.give_to_page(page, text, told)),
                None => Err(told),
            }
        })
    }

    /// What comes next is the person's to answer: from now on an Exit takes the change back, unless the elevated helper
    /// has it. [`answered`](Self::answered) ends this.
    pub fn asks_the_person(&self) -> Result<(), Withdrawn> {
        self.advance(ChangeStage::Asking)
    }

    /// The person has answered, and the app goes on with the change, unless an Exit has taken it back.
    pub fn answered(&self) -> Result<(), Withdrawn> {
        self.advance(ChangeStage::Going(Stage::Held))
    }

    fn advance(&self, stage: ChangeStage) -> Result<(), Withdrawn> {
        self.0.hold.advance(Request::Change(self.1, stage))
    }

    /// As [`Asked::ticket`].
    pub(crate) fn ticket(&self) -> &Ticket {
        &self.0
    }

    /// As [`Asked::failed`].
    pub fn failed(&self) -> Message {
        self.0.hold.asks.fail()
    }

    /// The person is told something else of the change. An Exit does not wait for it.
    pub fn told(&self) -> Message {
        self.0.hold.asks.tell()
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
        self.0.advance(Request::Update(UpdateStage::LetOut))
    }

    /// The update has ended. `failed` is what the person is to be told if it failed. Answers whether to tell them now: an
    /// Exit under way does not wait for them, and what failed is told when that Exit is given up.
    pub fn came_back(self, failed: Option<&str>) -> bool {
        let Hold { asks, id, .. } = &self.0;
        asks.change(|registry| {
            registry.entries.remove(id);
            let Some(failed) = failed else {
                return false;
            };
            if self.0.is_withdrawn() {
                return false;
            }
            if registry.phase.is_exiting() {
                registry.untold.push(failed.to_owned());
                return false;
            }
            true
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
