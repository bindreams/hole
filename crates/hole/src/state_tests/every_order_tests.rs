//! Every order of a Status with the requests and events that can make a report old, and what is shown and offered after
//! it. What is expected comes from the rules in [`Case::broken_rules`], which know nothing of how the app counts.

use super::*;
use crate::asked::{AskedDisconnect, AskedUnblock, OpenDisconnect};

// What a request can be answered ======================================================================================

/// What a Status tells that is shown. What else it tells is shown from no snapshot, but for why a connection ended and the
/// startup choice, which say nothing of the block: `only_a_connection_that_was_there_is_told_to_have_ended` and
/// `a_startup_choice_the_bridge_has_still_to_make_is_something_a_stop_ends` have those.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Report {
    connection: ConnectionState,
    lockdown: bool,
    cover: CoverReport,
    /// A connect failed, and its cover blocks the computer.
    blocked: bool,
}

const fn report(connection: ConnectionState, lockdown: bool, standing: CoverPresence) -> Report {
    Report {
        connection,
        lockdown,
        cover: CoverReport {
            standing,
            release_unconfirmed: false,
        },
        blocked: false,
    }
}

const fn unconfirmed(mut report: Report) -> Report {
    report.cover.release_unconfirmed = true;
    report
}

const fn connect_failed(mut report: Report) -> Report {
    report.blocked = true;
    report
}

/// The reports where the order is what varies: a connection, one that is tried again and none, Lockdown on and off, no block, which is what an
/// event can make old, a block that is measured, one that is not, and that of a connect that failed.
const FEW_REPORTS: [Report; 6] = [
    report(ConnectionState::Stopped, true, CoverPresence::Absent),
    report(ConnectionState::Connected, false, CoverPresence::Absent),
    report(ConnectionState::Stopped, true, CoverPresence::Live),
    report(ConnectionState::Reconnecting, true, CoverPresence::Live),
    unconfirmed(report(ConnectionState::Connected, true, CoverPresence::Absent)),
    connect_failed(report(ConnectionState::Stopped, false, CoverPresence::Absent)),
];

/// What a report says may block the network.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Block {
    /// The kill switch.
    Standing,
    /// It could not be measured, which a release does not change.
    Unmeasured,
    Unconfirmed,
    ConnectFailed,
}

impl Block {
    fn is_of_the_kill_switch(self) -> bool {
        match self {
            Self::Standing => true,
            Self::Unmeasured => true,
            Self::Unconfirmed => false,
            Self::ConnectFailed => false,
        }
    }

    fn is_any(self) -> bool {
        true
    }
}

impl Report {
    /// Every report that the bridge can send.
    ///
    /// The block of a connect that failed is there only while no session is: one posture of `ProxyManager` holds either.
    /// So it is in no report of a connection that is up or ending. (No start of today's bridge makes that block, so none of
    /// those is sent at all.) All else goes together: the covers and Lockdown are measured and read for themselves, and a
    /// cover can be left over with Lockdown off.
    fn every() -> Vec<Self> {
        use ConnectionState::{Connected, Connecting, Disconnecting, Reconnecting, Stopped};
        use CoverPresence::{Absent, Indeterminate, Live, Recorded, Unreachable};
        let mut every = Vec::new();
        for connection in [Stopped, Connecting, Reconnecting, Connected, Disconnecting] {
            for lockdown in [false, true] {
                for standing in [Absent, Live, Recorded, Indeterminate, Unreachable] {
                    let plain = report(connection, lockdown, standing);
                    every.extend([plain, unconfirmed(plain)]);
                    if matches!(connection, Stopped | Connecting | Reconnecting) {
                        every.extend([connect_failed(plain), connect_failed(unconfirmed(plain))]);
                    }
                }
            }
        }
        every
    }

    fn blocks(self) -> Vec<Block> {
        let Self {
            connection: _,
            lockdown: _,
            cover: CoverReport {
                standing,
                release_unconfirmed,
            },
            blocked,
        } = self;
        let kill_switch = match standing {
            CoverPresence::Absent => None,
            CoverPresence::Live => Some(Block::Standing),
            CoverPresence::Recorded => Some(Block::Standing),
            CoverPresence::Indeterminate => Some(Block::Standing),
            CoverPresence::Unreachable => Some(Block::Unmeasured),
        };
        let others = [
            release_unconfirmed.then_some(Block::Unconfirmed),
            blocked.then_some(Block::ConnectFailed),
        ];
        kill_switch.into_iter().chain(others.into_iter().flatten()).collect()
    }

    fn answer(self) -> Result<BridgeResponse, ClientError> {
        let mut answer = status_of(self.connection, self.lockdown, self.cover.standing, self.blocked);
        let BridgeResponse::Status {
            release_unconfirmed, ..
        } = &mut answer
        else {
            unreachable!("it is a Status");
        };
        *release_unconfirmed = self.cover.release_unconfirmed;
        Ok(answer)
    }

    fn told(self) -> Answer {
        Answer {
            kind: ReqKind::Status,
            end: End::Told(self),
            result: self.answer(),
        }
    }
}

/// What the end of a request tells.
#[derive(Debug, Clone, Copy, PartialEq)]
enum End {
    /// A Status tells this.
    Told(Report),
    /// The Connect has made a connection, or found one.
    Runs,
    /// The Connect has made none, and the bridge tries to make one again.
    TriedAgain,
    /// Nothing runs: the Connect has failed, or the Disconnect was carried out.
    Stopped,
    /// The Disconnect has ended the connection and may have left a block.
    StoppedWithRest,
    /// The Unblock or the change of Lockdown was carried out.
    Done,
    /// The bridge answered, and did not say what became of the request, or nothing of the connection and the block.
    Unclear,
    /// The bridge has not carried it out, since an Unblock took it back.
    TakenBack,
    /// It never left the app.
    Unsent,
    /// It was written, and the bridge may have read it.
    Broken,
    NotReached,
    Refused,
}

impl End {
    /// What `outcome` says of a request of this `kind`. `None`: `BridgeClient::send` never answers the request so.
    fn of(kind: ReqKind, outcome: Outcome) -> Option<Self> {
        use ReqKind::{LockdownOff, LockdownOn, Other, Start, Status, Stop, Unblock};
        let only = |kinds: &[ReqKind], end| kinds.contains(&kind).then_some(end);
        let told = |connection| only(&[Status], Self::Told(report(connection, false, CoverPresence::Absent)));
        match outcome {
            Outcome::Ack => match kind {
                Status => None,
                Start => Some(Self::Runs),
                Stop => Some(Self::Stopped),
                Unblock => Some(Self::Done),
                LockdownOn => Some(Self::Done),
                LockdownOff => Some(Self::Done),
                Other => Some(Self::Unclear),
            },
            Outcome::StatusRunning => told(ConnectionState::Connected),
            Outcome::StatusStopped => told(ConnectionState::Stopped),
            Outcome::StatusConnecting => told(ConnectionState::Connecting),
            Outcome::StatusReconnecting => told(ConnectionState::Reconnecting),
            Outcome::StatusDisconnecting => told(ConnectionState::Disconnecting),
            Outcome::BridgeError => only(&[Status, Unblock, LockdownOn, LockdownOff, Other], Self::Unclear),
            Outcome::StopIncomplete => only(&[Stop], Self::StoppedWithRest),
            Outcome::StopFailed => only(&[Stop], Self::Unclear),
            Outcome::StartCancelled => only(&[Start], Self::Stopped),
            Outcome::StartReconnecting => only(&[Start], Self::TriedAgain),
            Outcome::StartTriedAgain => only(&[Start], Self::TriedAgain),
            Outcome::StartNetworkBlocked => only(&[Start], Self::Stopped),
            Outcome::StartExiting => only(&[Start], Self::Stopped),
            Outcome::StartNoServerSelected => only(&[Start], Self::Stopped),
            Outcome::StartSettingsUnreadable => only(&[Start], Self::Stopped),
            Outcome::StartUpdateUnfinished => only(&[Start], Self::Stopped),
            Outcome::StartTargetNotRecorded => only(&[Start], Self::Runs),
            Outcome::StartFailed => only(&[Start], Self::Stopped),
            Outcome::StartAlreadyRunning => only(&[Start], Self::Runs),
            Outcome::Metrics => only(&[Other], Self::Unclear),
            Outcome::Diagnostics => only(&[Other], Self::Unclear),
            Outcome::TestServerResult => only(&[Other], Self::Unclear),
            Outcome::Settings => only(&[Other], Self::Unclear),
            Outcome::PermissionDenied => Some(Self::Refused),
            Outcome::Connection => Some(Self::NotReached),
            Outcome::Closed => Some(Self::NotReached),
            Outcome::Transport => Some(Self::Broken),
            Outcome::NotEncoded => Some(Self::Unsent),
            Outcome::NotBuilt => Some(Self::Unsent),
            Outcome::UnexpectedStatus => Some(Self::Unclear),
            Outcome::Undecodable => Some(Self::Unclear),
            Outcome::OverLimit => Some(Self::Unclear),
            Outcome::VersionMismatch => Some(Self::Unclear),
            Outcome::ConsentRequired => only(&[Other], Self::Unclear),
            Outcome::CutoverInProgress => only(&[Other], Self::Unclear),
            Outcome::PayloadVerificationFailed => only(&[Other], Self::Unclear),
            Outcome::UpdateRefused => only(&[Other], Self::Unclear),
            Outcome::InvalidUpdateDestination => only(&[Other], Self::Unclear),
            Outcome::ConcurrentStart => only(&[Start], Self::Unclear),
            Outcome::ChangeRejected => only(&[Other], Self::Unclear),
            Outcome::WithdrawnUnsent => only(&[Start, LockdownOn, LockdownOff], Self::Unsent),
            Outcome::Withdrawn => only(&[LockdownOn], Self::TakenBack),
        }
    }

    fn is_answer(self) -> bool {
        match self {
            Self::Told(_) => true,
            Self::Runs => true,
            Self::TriedAgain => true,
            Self::Stopped => true,
            Self::StoppedWithRest => true,
            Self::Done => true,
            Self::Unclear => true,
            Self::TakenBack => true,
            Self::Unsent => false,
            Self::Broken => false,
            Self::NotReached => false,
            Self::Refused => false,
        }
    }

    /// The bridge was not there for this account, so it may be another one by now.
    fn is_break(self) -> bool {
        matches!(self, Self::Broken | Self::NotReached | Self::Refused)
    }

    /// Whether the bridge may have carried out the request, and did not say so.
    fn is_open(self) -> bool {
        matches!(self, Self::Unclear | Self::Broken)
    }
}

/// An answer that a request of this `kind` can get, and what it tells.
#[derive(Debug)]
struct Answer {
    kind: ReqKind,
    end: End,
    result: Result<BridgeResponse, ClientError>,
}

const COMMANDS: [ReqKind; 5] = [
    ReqKind::Start,
    ReqKind::Stop,
    ReqKind::Unblock,
    ReqKind::LockdownOn,
    ReqKind::LockdownOff,
];

async fn every_answer() -> Vec<Answer> {
    let mut answers = Vec::new();
    for kind in COMMANDS.into_iter().chain([ReqKind::Status, ReqKind::Other]) {
        for outcome in EVERY_OUTCOME {
            if let Some(end) = End::of(kind, outcome) {
                let result = outcome.make().await;
                answers.push(Answer { kind, end, result });
            }
        }
    }
    answers.push(Answer {
        kind: ReqKind::Stop,
        end: End::Stopped,
        result: Ok(BridgeResponse::StopFailed(StopError::Incomplete {
            left: vec![Leftover::Target, Leftover::Routes, Leftover::RoutesUnknown],
        })),
    });
    answers.extend(FEW_REPORTS.map(Report::told));
    answers
}

/// One answer for each thing that one can tell, and of the reports only the [few](FEW_REPORTS).
fn one_of_each(answers: &[Answer]) -> Vec<&Answer> {
    let mut each: Vec<&Answer> = Vec::new();
    for answer in answers {
        let is_wanted = match answer.end {
            End::Told(report) => FEW_REPORTS.contains(&report),
            _ => true,
        };
        if is_wanted && !each.iter().any(|a| (a.kind, a.end) == (answer.kind, answer.end)) {
            each.push(answer);
        }
    }
    each
}

// The orders ==========================================================================================================

#[derive(Debug, Clone, Copy)]
struct Request<'a> {
    kind: ReqKind,
    /// `None`: it has not ended.
    answer: Option<&'a Answer>,
    /// The app has it still: it waits for an earlier request or for the person.
    is_held: bool,
    /// The elevated run of Hole sends it, so what the bridge answers is no answer to this account.
    is_elevated: bool,
}

impl<'a> Request<'a> {
    fn ended(answer: &'a Answer) -> Self {
        Self {
            kind: answer.kind,
            answer: Some(answer),
            is_held: false,
            is_elevated: false,
        }
    }

    /// Its steps, as the request number `i`.
    fn steps(&self, i: usize) -> Vec<Step> {
        match self.answer {
            Some(_) => vec![Step::Sent(i), Step::Ended(i)],
            None if self.is_held => vec![Step::Asked(i)],
            None => vec![Step::Sent(i)],
        }
    }

    /// The command of this `kind`, held if it can be, under way and with each of these answers.
    fn each(kind: ReqKind, answers: &[&'a Answer]) -> Vec<Self> {
        let ended = answers.iter().filter(|answer| answer.kind == kind);
        let pending = |is_held| Self {
            kind,
            answer: None,
            is_held,
            is_elevated: false,
        };
        // The others wait for nothing.
        let can_be_held = matches!(kind, ReqKind::Start | ReqKind::LockdownOn | ReqKind::LockdownOff);
        let held = can_be_held.then(|| pending(true));
        let ended = ended.map(|answer| Self::ended(answer));
        ended.chain([pending(false)]).chain(held).collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Step {
    /// The person asks for this one of the requests, and it does not leave the app.
    Asked(usize),
    /// The person asks for this one of the requests, and it is sent.
    Sent(usize),
    Ended(usize),
    Silence,
    /// Another request is answered, which says nothing of the connection or the block.
    Heard,
}

/// Every order of the steps of both that keeps the order of each.
pub(super) fn interleaved<Step: Copy>(a: &[Step], b: &[Step]) -> Vec<Vec<Step>> {
    let (Some((first_a, rest_a)), Some((first_b, rest_b))) = (a.split_first(), b.split_first()) else {
        return vec![[a, b].concat()];
    };
    let after = |first: Step, rest: Vec<Vec<Step>>| rest.into_iter().map(move |rest| [vec![first], rest].concat());
    after(*first_a, interleaved(rest_a, b))
        .chain(after(*first_b, interleaved(a, rest_b)))
        .collect()
}

/// The orders of two commands that the person asks for in this order. What `second` waits for is over before it is sent. A
/// second Disconnect is the first one.
fn orders_of_two(first: Request, second: Request) -> Vec<Vec<Step>> {
    let goes_beside = match second.kind {
        ReqKind::Stop => first.kind != ReqKind::Stop,
        ReqKind::Unblock => true,
        ReqKind::LockdownOff => first.kind == ReqKind::Unblock,
        ReqKind::Start | ReqKind::LockdownOn => false,
        ReqKind::Status | ReqKind::Other => unreachable!("it is no command"),
    };
    let mut orders = interleaved(&first.steps(0), &second.steps(1));
    orders.retain(|order| {
        let at = |step| order.iter().position(|s| *s == step);
        let asked = |i| at(Step::Sent(i)).or(at(Step::Asked(i)));
        let is_first_over = at(Step::Ended(0)).is_some_and(|ended| Some(ended) < at(Step::Sent(1)));
        is_first_over || ((goes_beside || second.is_held) && asked(0) < asked(1))
    });
    orders
}

/// When the service manager names the state of a bridge that was not reached, and whether an update is under way.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Mode {
    NamedAtOnce,
    /// After the last step. So is the public status read.
    NamedLate,
    Update,
}

/// What the tray shows of the connection, the block and Lockdown.
#[derive(Debug, PartialEq)]
pub(crate) struct Menu {
    /// The status line, and the tooltip after the app's name.
    pub(crate) status: &'static str,
    /// The items that act on the connection or the block.
    pub(crate) items: Vec<&'static str>,
    /// The Lockdown item: its text, its tick, and whether it can be clicked.
    pub(crate) lockdown: (&'static str, bool, bool),
}

impl Menu {
    fn primary(&self) -> &'static str {
        self.items[0]
    }

    /// The text of the Disconnect beside another primary action.
    fn disconnect_beside(&self) -> Option<&'static str> {
        self.items[1..].iter().copied().find(|text| is_disconnect(text))
    }

    fn offers_disconnect(&self) -> bool {
        self.items.iter().any(|text| is_disconnect(text))
    }

    pub(super) fn offers_unblock(&self) -> bool {
        self.items.iter().any(|text| text.starts_with("Unblock Network"))
    }
}

fn is_disconnect(text: &str) -> bool {
    text.starts_with("Disconnect")
}

/// What a dashboard shows: `statusTextFor`, `commandFor`, `offersDisconnect` and `disconnectTextFor` in
/// `ui/connection-state.ts`, and in place of the settings the text for a bridge that has shown none.
#[derive(Debug, PartialEq)]
struct Dashboard {
    status: &'static str,
    power_button_disconnects: bool,
    /// The text of the Disconnect beside a power button that connects.
    disconnect: Option<&'static str>,
    missing_settings: &'static str,
    /// It shows the traffic figures, which are from the bridge's answers to this account.
    has_figures: bool,
}

impl Dashboard {
    fn of(snap: &ProxySnapshot) -> Self {
        let missing_settings = snap.bridge.missing_settings_notice();
        let wire = ProxySnapshotWire::from(snap.clone());
        let named = || wire.bridge_notice.expect("a bridge that did not answer is named");
        let (status, power_button_disconnects) = match wire.state {
            ShownConnection::Stopped => (wire.bridge_notice.unwrap_or("Disconnected"), false),
            ShownConnection::ConnectFailed => ("Connection failed", false),
            ShownConnection::Checking => (named(), false),
            ShownConnection::Connecting => ("Connecting...", true),
            ShownConnection::Reconnecting => ("Reconnecting...", true),
            ShownConnection::Connected => ("Connected", true),
            ShownConnection::Disconnecting => ("Disconnecting...", true),
            ShownConnection::DisconnectFailed => ("Disconnect failed", true),
            ShownConnection::Silent => (named(), true),
        };
        let is_offered = (wire.disconnect_lifts_block || wire.may_still_run) && !power_button_disconnects;
        let text = match wire.disconnect_lifts_block {
            true => LIFTS,
            false => "Disconnect",
        };
        Self {
            status,
            power_button_disconnects,
            disconnect: is_offered.then_some(text),
            missing_settings,
            has_figures: wire.bridge_answers,
        }
    }
}

const LIFTS: &str = "Disconnect (lifts the block)";

/// All that is shown and offered of a snapshot.
#[derive(Debug, PartialEq)]
struct Shown {
    menu: Menu,
    /// Whether the tray icon is that of a connection.
    connected_icon: bool,
    dashboard: Dashboard,
}

/// The tray, which the library does not have.
pub(crate) struct Tray {
    pub(crate) menu: fn(&ProxySnapshot) -> Menu,
    /// Whether the person is told that a Connect, or a Disconnect, with this answer has failed.
    pub(crate) connect_failed: fn(&Result<BridgeResponse, ClientError>) -> bool,
    pub(crate) disconnect_failed: fn(&Result<BridgeResponse, ClientError>) -> bool,
}

impl Tray {
    fn show(&self, snap: &ProxySnapshot) -> Shown {
        Shown {
            menu: (self.menu)(snap),
            connected_icon: snap.running(),
            dashboard: Dashboard::of(snap),
        }
    }
}

/// The orders that break a rule.
#[derive(Default)]
struct Broken {
    orders: usize,
    /// The shortest of them, and how many steps it has.
    example: String,
    steps: usize,
}

/// The rules that are broken, of how many orders.
pub(crate) struct Findings<'a> {
    tray: &'a Tray,
    /// Whether the orders are also checked [`Mode::NamedLate`].
    late: bool,
    orders: usize,
    wrong: std::collections::BTreeMap<String, Broken>,
}

impl<'a> Findings<'a> {
    fn new(tray: &'a Tray) -> Self {
        Self {
            tray,
            late: true,
            orders: 0,
            wrong: Default::default(),
        }
    }

    async fn check(&mut self, requests: &[Request<'_>], steps: &[Step], tolds: &[Option<Report>]) {
        let is_unnamed = |request: &Request| {
            let end = request.answer.map(|answer| answer.end);
            is_about_the_connection(request.kind) && matches!(end, Some(End::NotReached | End::Broken | End::Refused))
        };
        let modes = [
            Some(Mode::NamedAtOnce),
            (self.late && requests.iter().any(is_unnamed)).then_some(Mode::NamedLate),
            // An update stops the bridge for a while, so its silence is not shown.
            (!steps.contains(&Step::Silence)).then_some(Mode::Update),
        ];
        for mode in modes.into_iter().flatten() {
            for &told in tolds {
                let case = Case {
                    told,
                    requests,
                    steps,
                    mode,
                };
                self.orders += 1;
                let snap = case.carry_out(self.tray).await;
                let shown = self.tray.show(&snap);
                for rule in case.broken_rules(&snap, &shown, self.tray) {
                    let found = self.wrong.entry(rule).or_default();
                    found.orders += 1;
                    if found.orders == 1 || steps.len() < found.steps {
                        found.steps = steps.len();
                        found.example = format!("{case}\n    shown: {shown:?}\n    from: {snap:?}");
                    }
                }
            }
        }
    }

    #[track_caller]
    pub(crate) fn assert_none(self) {
        let wrong: Vec<_> = self
            .wrong
            .iter()
            .map(|(rule, broken)| format!("{rule}, {} times, e.g.\n    {}", broken.orders, broken.example))
            .collect();
        assert!(wrong.is_empty(), "of {} orders:\n{}", self.orders, wrong.join("\n"));
    }
}

struct Case<'a> {
    told: Option<Report>,
    requests: &'a [Request<'a>],
    steps: &'a [Step],
    mode: Mode,
}

impl std::fmt::Display for Case<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}, told {:?}", self.mode, self.told)?;
        for step in self.steps {
            match step {
                Step::Asked(i) => write!(f, "; {:?} asked and held", self.requests[*i].kind)?,
                Step::Sent(i) => write!(f, "; {:?} sent", self.requests[*i].kind)?,
                Step::Ended(i) => {
                    let Answer { kind, end, .. } = self.requests[*i].answer.unwrap();
                    write!(f, "; {kind:?} ends {end:?}")?;
                }
                Step::Silence | Step::Heard => write!(f, "; {step:?}")?,
            }
        }
        Ok(())
    }
}

/// What holds a request while it is under way.
enum Held {
    Asked(Asked),
    Disconnect(OpenDisconnect),
    /// Open until it is dropped.
    Unblock {
        _open: AskedUnblock,
    },
    /// The app's own question.
    Nothing,
}

impl Held {
    fn sent(kind: ReqKind, asks: &Asks) -> Self {
        let mut held = Self::of(kind, asks);
        if let Self::Asked(asked) = &mut held {
            asked.let_out().unwrap();
        }
        held
    }

    fn of(kind: ReqKind, asks: &Asks) -> Self {
        let ask = |ask| Self::Asked(asks.ask(ask));
        match kind {
            ReqKind::Start => ask(Ask::Connect),
            ReqKind::LockdownOn => ask(Ask::LockdownOn),
            ReqKind::LockdownOff => ask(Ask::LockdownOff),
            ReqKind::Stop => match asks.ask_disconnect() {
                AskedDisconnect::Sent(open) => Self::Disconnect(open),
                other => unreachable!("{other:?}"),
            },
            ReqKind::Unblock => Self::Unblock {
                _open: asks.ask_unblock(),
            },
            ReqKind::Status | ReqKind::Other => Self::Nothing,
        }
    }
}

const CHECKING: &str = "Checking status...";
const UNREACHED: &str = "Bridge stopped";
const SILENT: &str = "Bridge not responding";
const NO_ACCESS: &str = "No access to the bridge";

fn is_about_the_connection(kind: ReqKind) -> bool {
    matches!(kind, ReqKind::Status | ReqKind::Start | ReqKind::Stop)
}

impl Case<'_> {
    async fn carry_out(&self, tray: &Tray) -> ProxySnapshot {
        let nowhere = PathBuf::new;
        let link = BridgeLink::with_service_log_dir(
            nowhere(),
            nowhere(),
            noop_hook(),
            stopped_service(),
            nothing_published(),
        );
        let begin = |kind| {
            let decision = match self.mode {
                Mode::Update => CutoverDecision::Mask,
                Mode::NamedAtOnce | Mode::NamedLate => CutoverDecision::PassThrough,
            };
            link.begin_under(kind, decision)
        };
        if let Some(told) = self.told {
            link.cell()
                .commit_status(told.connection, None, told.lockdown, told.cover, told.blocked);
        }
        let mut under_way: Vec<_> = self.requests.iter().map(|_| None).collect();
        let mut held = Vec::new();
        let mut unnamed = Vec::new();
        for step in self.steps {
            match *step {
                Step::Asked(i) => held.push(Held::of(self.requests[i].kind, link.asks())),
                Step::Sent(i) => {
                    let Request { kind, is_elevated, .. } = self.requests[i];
                    let mut start = begin(kind);
                    if is_elevated {
                        start.asker = Asker::Administrator;
                    }
                    under_way[i] = Some((Held::sent(kind, link.asks()), start));
                }
                Step::Ended(i) => {
                    let (held, start) = under_way[i].take().unwrap();
                    let Answer { kind, result, .. } = self.requests[i].answer.unwrap();
                    let asked = match &held {
                        Held::Asked(asked) => Some(asked),
                        Held::Disconnect(_) | Held::Unblock { .. } | Held::Nothing => None,
                    };
                    match link.record(*kind, start, result, asked) {
                        Some(unreached) if self.mode == Mode::NamedLate => unnamed.push(unreached),
                        Some(unreached) => link.finish_unreached(unreached).await,
                        None => {}
                    }
                    match held {
                        Held::Asked(mut asked) => {
                            asked.came_back(SendEnd::of(result));
                            if *kind == ReqKind::Start && !(tray.connect_failed)(result) {
                                asked.settle();
                            }
                        }
                        Held::Disconnect(open) => open.end(&match (tray.disconnect_failed)(result) {
                            true => Err("m".to_owned()),
                            false => Ok(crate::toggle::ToggleOutcome::Stopped),
                        }),
                        Held::Unblock { .. } | Held::Nothing => {}
                    }
                }
                Step::Silence => link.cell().commit_at_once(false, ProxyStateCell::commit_silent),
                Step::Heard => {
                    let heard = Ok(BridgeResponse::Ack);
                    assert!(link
                        .record(ReqKind::Other, begin(ReqKind::Other), &heard, None)
                        .is_none());
                }
            }
        }
        for unreached in unnamed {
            link.finish_unreached(unreached).await;
        }
        link.cell().snapshot()
    }

    // What happened when ----------------------------------------------------------------------------------------------

    fn at(&self, step: Step) -> Option<usize> {
        self.steps.iter().position(|s| *s == step)
    }

    fn sent(&self, request: usize) -> usize {
        self.at(Step::Sent(request)).unwrap()
    }

    /// The requests that have ended up to the step `until`: which, when, of what kind and how.
    fn ends_until(&self, until: usize) -> impl Iterator<Item = (usize, usize, ReqKind, End)> + '_ {
        let steps = self.steps.iter().enumerate().take_while(move |(at, _)| *at <= until);
        steps.filter_map(|(at, step)| match step {
            Step::Ended(i) => {
                let answer = self.requests[*i].answer.unwrap();
                Some((*i, at, answer.kind, answer.end))
            }
            Step::Asked(_) | Step::Sent(_) | Step::Silence | Step::Heard => None,
        })
    }

    fn ends(&self) -> impl Iterator<Item = (usize, usize, ReqKind, End)> + '_ {
        self.ends_until(self.steps.len())
    }

    /// Whether the person took this Connect back before the step `until`.
    fn is_taken_back(&self, connect: usize, until: usize) -> bool {
        self.takes_back_a_connect(&self.steps[self.sent(connect) + 1..until])
    }

    /// Whether a Status that tells this is news of the connection. During an update one that tells of none is not.
    fn is_news(&self, report: Report) -> bool {
        report.connection == ConnectionState::Connected || self.mode != Mode::Update
    }

    // The rules -------------------------------------------------------------------------------------------------------

    /// The status line of the bridge is what the last step that says anything of the bridge says. Once the bridge has answered anything,
    /// that is the newest connection that it told of, unless something that can have changed it came later.
    fn expected_text(&self) -> &'static str {
        // `None` for an answer.
        let word = |step: &Step| match step {
            Step::Asked(_) => None,
            Step::Sent(_) => None,
            Step::Silence => Some(Some(SILENT)),
            Step::Heard => Some(None),
            Step::Ended(i) => {
                let Answer { kind, end, .. } = self.requests[*i].answer.unwrap();
                match end {
                    _ if end.is_answer() => Some(None),
                    _ if !is_about_the_connection(*kind) => None,
                    End::Refused => Some(Some(NO_ACCESS)),
                    End::NotReached | End::Broken => (self.mode != Mode::Update).then_some(Some(UNREACHED)),
                    _ => None,
                }
            }
        };
        let words = self
            .steps
            .iter()
            .enumerate()
            .filter_map(|(at, step)| Some((at, word(step)?)));
        let words: Vec<_> = words.collect();
        // The service manager is asked last, and the public status is read last. No silence answers for either.
        let last_exchange = words.iter().rev().find(|(at, _)| self.steps[*at] != Step::Silence);
        if let (Mode::NamedLate, Some((_, Some(text)))) = (self.mode, last_exchange) {
            return text;
        }
        let heard = match words.last() {
            Some((_, Some(text))) => return text,
            Some((at, None)) => *at,
            None => return self.told.map_or(CHECKING, |told| text_of(told.connection)),
        };

        let (current, is_changed) = self.connection_at(heard);
        let since = words.iter().rev().find(|(_, word)| word.is_some()).map(|(at, _)| *at);
        let is_status_answered = self
            .ends_until(heard)
            .any(|(_, at, kind, end)| kind == ReqKind::Status && end.is_answer() && Some(at) > since);
        match current {
            Some(connection) => text_of(connection),
            // A Status that tells nothing counts as: nothing runs.
            None if self.told.is_none() && !is_changed && is_status_answered => text_of(ConnectionState::Stopped),
            None => CHECKING,
        }
    }

    /// The connection that is known at the step `until`, and whether anything before it can have changed it.
    ///
    /// The bridge may have answered a Status, and a Connect that was taken back, before the last event.
    fn connection_at(&self, until: usize) -> (Option<ConnectionState>, bool) {
        let mut current = self.told.map(|told| told.connection);
        let mut changed: Option<usize> = None;
        for (i, at, kind, end) in self.ends_until(until) {
            let is_newest = changed < Some(self.sent(i));
            if end.is_break() {
                (current, changed) = (None, Some(at));
                continue;
            }
            let told = match end {
                End::Told(report) if self.is_news(report) && is_newest => {
                    current = Some(report.connection);
                    continue;
                }
                End::Runs => Some(ConnectionState::Connected),
                End::TriedAgain => Some(ConnectionState::Reconnecting),
                End::Stopped | End::StoppedWithRest => Some(ConnectionState::Stopped),
                End::Unclear if is_connect_or_disconnect(kind) => None,
                _ => continue,
            };
            let stands = kind == ReqKind::Stop || !self.is_taken_back(i, at);
            // An answer that says what is known already makes no older word doubtful.
            let is_known = told.is_some() && current == told;
            if is_known && self.is_disconnected(i, at) {
                continue;
            }
            current = told.filter(|_| stands || is_newest || is_known);
            changed = Some(at);
        }
        (current, changed.is_some())
    }

    /// Whether a Disconnect that took this Connect back was carried out before the step `until`. The Connect can have no
    /// effect after it.
    fn is_disconnected(&self, request: usize, until: usize) -> bool {
        self.requests[request].kind == ReqKind::Start
            && self.ends_until(until).any(|(i, at, kind, end)| {
                (kind, end) == (ReqKind::Stop, End::Stopped) && at < until && self.sent(i) > self.sent(request)
            })
    }

    /// Whether an Unblock that took this turning on of Lockdown back was carried out. The bridge refuses it after that.
    fn is_unblocked(&self, request: usize, until: usize) -> bool {
        self.requests[request].kind == ReqKind::LockdownOn
            && self.ends_until(until).any(|(i, _, kind, end)| {
                (kind, end) == (ReqKind::Unblock, End::Done) && self.sent(i) > self.sent(request)
            })
    }

    /// The requests of this `kind` that have left the app and were not answered.
    fn under_way(&self, kind: ReqKind) -> impl Iterator<Item = usize> + '_ {
        let requests = self.requests.iter().enumerate();
        requests.filter_map(move |(i, request)| {
            (request.kind == kind && request.answer.is_none() && !request.is_held).then_some(i)
        })
    }

    /// What this app does to the connection: what the person asked for last, or a Connect that they took back and that the
    /// bridge may still carry out.
    fn own(&self) -> Option<&'static str> {
        let end = self.steps.len();
        let held = self.requests.iter().enumerate();
        let mut held = held.filter(|(_, request)| request.kind == ReqKind::Start && request.is_held);
        let is_held = held.any(|(i, _)| {
            let asked = self.at(Step::Asked(i)).unwrap();
            !self.takes_back_a_connect(&self.steps[asked..])
        });
        let is_standing = self.under_way(ReqKind::Start).any(|i| !self.is_taken_back(i, end));
        let may_connect = self.under_way(ReqKind::Start).any(|i| !self.is_disconnected(i, end));
        match self.under_way(ReqKind::Stop).next() {
            _ if is_held || is_standing => Some("Connecting..."),
            Some(_) => Some("Disconnecting..."),
            None => may_connect.then_some("Connecting..."),
        }
    }

    fn takes_back_a_connect(&self, steps: &[Step]) -> bool {
        steps.iter().any(|step| match step {
            Step::Sent(i) => matches!(self.requests[*i].kind, ReqKind::Stop | ReqKind::Unblock),
            Step::Asked(_) | Step::Ended(_) | Step::Silence | Step::Heard => false,
        })
    }

    /// The last step up to `until` at which the bridge refused this account.
    fn last_refusal(&self, until: usize) -> Option<usize> {
        let refusals = self.ends_until(until).filter(|(.., end)| *end == End::Refused);
        refusals.map(|(_, at, ..)| at).max()
    }

    /// Whether the bridge refuses this account at the step `until`, as far as is known: since it did, it has answered
    /// nothing that this account sent after that.
    fn is_refused_at(&self, until: usize) -> bool {
        let Some(refused) = self.last_refusal(until) else {
            return false;
        };
        let is_heard = self.at(Step::Heard).is_some_and(|at| refused < at && at <= until);
        let mut ends = self.ends_until(until);
        let is_answered =
            ends.any(|(i, _, _, end)| end.is_answer() && !self.requests[i].is_elevated && self.sent(i) > refused);
        !is_heard && !is_answered
    }

    /// The Lockdown setting as the newest word says it at the step `until`, and whether that is certain: a change that left
    /// open whether it was carried out, and would have made it the same, makes it uncertain. `None` if such a change may have
    /// made it another, or if nobody told of it since the bridge last refused this account. A Status that was sent before the
    /// refusal may tell what was so before it, and what a change does while the account is refused says nothing of a later
    /// one. A change that is under way has changed nothing yet.
    fn lockdown_at(&self, until: usize) -> Option<(bool, bool)> {
        struct Change {
            request: usize,
            at: usize,
            turns: bool,
            end: End,
        }
        let changes = self.ends_until(until).filter_map(|(request, at, kind, end)| {
            let turns = match kind {
                ReqKind::LockdownOn => true,
                ReqKind::LockdownOff | ReqKind::Unblock => false,
                _ => return None,
            };
            let may_have = end == End::Done || end.is_open();
            (may_have && !self.is_unblocked(request, until)).then_some(Change {
                request,
                at,
                turns,
                end,
            })
        });
        let changes: Vec<_> = changes.collect();
        let done = || changes.iter().filter(|change| change.end == End::Done);

        let refused = self.last_refusal(until);

        // For each word: the step from which on it is true, when it came, the value, and the change that it is of.
        let told = self.ends_until(until).filter_map(|(i, at, _, end)| match end {
            End::Told(report) => Some((Some(self.sent(i)), at, report.lockdown, None)),
            _ => None,
        });
        let told = told.filter(|(since, ..)| *since > refused);
        let first = self.told.filter(|_| refused.is_none());
        let words = first.map(|told| (None, 0, told.lockdown, None)).into_iter();
        let changed = done().filter(|change| !self.is_refused_at(change.at));
        let changed = changed.map(|change| (Some(change.at), change.at, change.turns, Some(change.request)));
        let words = words.chain(told).chain(changed);
        let is_newer = |change: &Change, since: Option<usize>, by: Option<usize>| {
            // The bridge may have carried out the Unblock that took it back after it.
            let took_it_back = by.is_some_and(|by| {
                let kinds = (self.requests[by].kind, self.requests[change.request].kind);
                kinds == (ReqKind::LockdownOn, ReqKind::Unblock) && self.sent(change.request) > self.sent(by)
            });
            by != Some(change.request) && (Some(change.at) > since || took_it_back)
        };
        let words = words.filter(|(_, at, ..)| refused.is_none_or(|refused| *at > refused));
        let words = words.filter(|(since, _, _, by)| !done().any(|change| is_newer(change, *since, *by)));
        let (since, _, value, by) = words.max_by_key(|(since, at, ..)| (*at, since.is_some()))?;
        let doubts = changes
            .iter()
            .filter(|change| change.end.is_open() && is_newer(change, since, by));
        let doubts: Vec<_> = doubts.collect();
        let is_possible = doubts.iter().all(|change| change.turns == value);
        is_possible.then_some((value, doubts.is_empty()))
    }

    /// The events that can have made a block, or left one: from which step on, and the step that told of it.
    fn makers(&self) -> Vec<(usize, usize)> {
        let steps = self.steps.iter().enumerate();
        let makers = steps.filter_map(|(at, step)| {
            let (i, kind, end) = match step {
                Step::Asked(_) | Step::Sent(_) | Step::Heard => return None,
                Step::Silence => return Some((at, at)),
                Step::Ended(i) => {
                    let answer = self.requests[*i].answer.unwrap();
                    (*i, answer.kind, answer.end)
                }
            };
            let may_have = match (kind, end) {
                (_, End::Broken | End::NotReached | End::Refused) => true,
                (_, End::Unsent | End::TakenBack) => false,
                // Somebody else has turned Lockdown on since it was told off.
                (_, End::Told(_)) => {
                    let is_turned_on = matches!(self.lockdown_at(at - 1), Some((false, _)))
                        && matches!(self.lockdown_at(at), Some((true, _)));
                    return is_turned_on.then(|| (self.sent(i), at));
                }
                (ReqKind::Start, End::Stopped | End::TriedAgain | End::Runs) => {
                    let known = match end {
                        End::Runs => ConnectionState::Connected,
                        End::TriedAgain => ConnectionState::Reconnecting,
                        _ => ConnectionState::Stopped,
                    };
                    !self.is_disconnected(i, at) || self.connection_at(at - 1).0 != Some(known)
                }
                (ReqKind::LockdownOn, _) => !self.is_unblocked(i, at),
                _ => COMMANDS.contains(&kind) && !self.is_release(at),
            };
            may_have.then_some((at, at))
        });
        makers.collect()
    }

    /// Whether the step `at` is the end of a request that has released every block.
    fn is_release(&self, at: usize) -> bool {
        let Step::Ended(i) = self.steps[at] else {
            return false;
        };
        let Answer { kind, end, .. } = self.requests[i].answer.unwrap();
        matches!(
            (kind, end),
            (ReqKind::Stop, End::Stopped) | (ReqKind::Unblock | ReqKind::LockdownOff, End::Done)
        )
    }

    /// Each report of something that may block: from which step on it may be true, when it came, and of what it tells.
    fn blocks(&self) -> Vec<(Option<usize>, Option<usize>, Block)> {
        let mut all = Vec::new();
        let mut tell = |since, told, blocks: Vec<Block>| all.extend(blocks.into_iter().map(|b| (since, told, b)));
        if let Some(told) = self.told {
            tell(None, None, told.blocks());
        }
        for (i, at, _, end) in self.ends() {
            match end {
                End::Told(report) => tell(Some(self.sent(i)), Some(at), report.blocks()),
                End::StoppedWithRest => tell(Some(at), Some(at), vec![Block::Standing]),
                _ => {}
            }
        }
        all
    }

    /// The steps at which something that ends what this tells of came after it may have been measured.
    fn ended_at(&self, (since, _, block): (Option<usize>, Option<usize>, Block)) -> impl Iterator<Item = usize> + '_ {
        let ends = self.ends().filter(move |(i, at, kind, end)| {
            let is_end = match (kind, end) {
                _ if self.is_release(*at) => block != Block::Unmeasured,
                // After its Disconnect it has no effect.
                (ReqKind::Start, End::Runs) => block == Block::ConnectFailed && !self.is_disconnected(*i, *at),
                _ => false,
            };
            is_end && Some(*at) > since
        });
        ends.map(|(_, at, ..)| at)
    }

    /// The Statuses that were sent after the step `told`: which, and when they were answered.
    fn newer_statuses(&self, told: Option<usize>) -> impl Iterator<Item = (usize, usize)> + '_ {
        let statuses = self.ends().filter(|(_, _, _, end)| matches!(end, End::Told(_)));
        let statuses = statuses.map(|(i, at, ..)| (i, at));
        statuses.filter(move |(i, _)| Some(self.sent(*i)) > told)
    }

    /// Whether what this tells of may be gone: it is ended, or a newer Status tells what there is.
    fn may_be_over(&self, block: (Option<usize>, Option<usize>, Block)) -> bool {
        self.ended_at(block).next().is_some() || self.newer_statuses(block.1).next().is_some()
    }

    /// Whether another request ended while this one was under way, which ended at the step `at`.
    fn is_overtaken(&self, request: usize, at: usize) -> bool {
        let meanwhile = &self.steps[self.sent(request) + 1..at];
        meanwhile.iter().any(|step| matches!(step, Step::Ended(_)))
    }

    /// Whether it is known to be gone. A Status that something overtook does not say so: what the bridge told of by then may
    /// be from after the Status. If a Status tells of the block after its end, the app knows of the end only if it was the last
    /// thing before, and if no block that could not be measured outlasted it.
    fn is_over(&self, block: (Option<usize>, Option<usize>, Block)) -> bool {
        let is_last_before = |at: usize, told: usize| {
            let between = self.steps.get(at + 1..told).unwrap_or_default();
            !between
                .iter()
                .any(|step| matches!(step, Step::Ended(_) | Step::Silence))
        };
        // No connection is shown for it, so nothing tells of it later.
        let is_of_a_taken_back = |at: usize| {
            self.ends()
                .any(|(i, end, kind, _)| end == at && kind == ReqKind::Start && self.is_taken_back(i, at))
        };
        let mut before = self.blocks().into_iter().filter(|(_, told, _)| *told < block.1);
        let is_hidden = before.any(|(.., block)| block == Block::Unmeasured);
        let is_known = |at: usize| match block.1 {
            Some(told) if at < told => is_last_before(at, told) && !is_hidden && !is_of_a_taken_back(at),
            _ => true,
        };
        let mut statuses = self.newer_statuses(block.1);
        self.ended_at(block).any(is_known) || statuses.any(|(i, at)| !self.is_overtaken(i, at))
    }

    fn all_may_be_over(&self, of: fn(Block) -> bool) -> bool {
        let mut blocks = self.blocks().into_iter().filter(|(.., block)| of(*block));
        blocks.all(|block| self.may_be_over(block))
    }

    fn are_all_over(&self, of: fn(Block) -> bool) -> bool {
        let mut blocks = self.blocks().into_iter().filter(|(.., block)| of(*block));
        blocks.all(|block| self.is_over(block))
    }

    /// The reports that there is no such block: from which step on each is true, and when it came.
    fn reports_of_none(&self, of: fn(Block) -> bool) -> Vec<(Option<usize>, Option<usize>)> {
        let is_none = |report: Report| !report.blocks().into_iter().any(of);
        let first = self.told.filter(|told| is_none(*told)).map(|_| (None, None));
        let later = self.ends().filter_map(|(i, at, kind, end)| match (kind, end) {
            (ReqKind::Status, End::Told(report)) if is_none(report) => Some((Some(self.sent(i)), Some(at))),
            // The bridge may have answered this account before it refused it, and a block can have come since.
            _ if self.is_release(at) && !self.requests[i].is_elevated && self.is_refused_at(at) => {
                Some((Some(self.sent(i)), Some(at)))
            }
            _ => self.is_release(at).then_some((Some(at), Some(at))),
        });
        first.into_iter().chain(later).collect()
    }

    /// Whether a command that can bring a block has left the app and was not answered: the turning on of Lockdown, and under
    /// Lockdown a Connect.
    fn is_one_under_way(&self) -> bool {
        let end = self.steps.len();
        let is_off = matches!(self.lockdown_at(end), Some((false, _)));
        let mut turns_on = self.under_way(ReqKind::LockdownOn);
        let mut connects = self.under_way(ReqKind::Start);
        turns_on.any(|on| !self.is_unblocked(on, end))
            || (!is_off && connects.any(|start| !self.is_disconnected(start, end)))
    }

    /// Whether the `report` is from after the event `maker`. What a silent bridge answers in the end is newer than its silence.
    fn is_after(&self, (since, told): (Option<usize>, Option<usize>), maker: usize) -> bool {
        since >= Some(maker) || (self.steps[maker] == Step::Silence && told > Some(maker))
    }

    /// Whether there may be no such block, as far as is known: none under way, and a report of none is from after everything
    /// that can have made one.
    fn may_be_none(&self, of: fn(Block) -> bool) -> bool {
        let makers = self.makers();
        let is_last = |report| makers.iter().all(|(maker, _)| self.is_after(report, *maker));
        !self.is_one_under_way() && self.all_may_be_over(of) && self.reports_of_none(of).into_iter().any(is_last)
    }

    /// Whether there may be no block. Without a report of one there is none while Lockdown is off.
    fn may_be_open(&self) -> bool {
        let is_off = matches!(self.lockdown_at(self.steps.len()), Some((false, _)));
        let turns_on = self.is_one_under_way();
        (is_off && !turns_on && self.all_may_be_over(Block::is_any)) || self.may_be_none(Block::is_any)
    }

    /// Whether the bridge told that there is no such block, and nothing since can have made one.
    fn is_known_none(&self, of: fn(Block) -> bool) -> bool {
        if self.is_one_under_way() || !self.are_all_over(of) {
            return false;
        }
        let makers = self.makers();
        let blocks = self.blocks();
        // An overtaken Status does not say so, as of a block that was told of.
        let is_overtaken = |told: Option<usize>| match told.map(|at| self.steps[at]) {
            Some(Step::Ended(i)) => self.is_overtaken(i, told.unwrap()) && self.requests[i].kind == ReqKind::Status,
            _ => false,
        };
        let mut reports = self
            .reports_of_none(of)
            .into_iter()
            .filter(|(_, told)| !is_overtaken(*told));
        reports.any(|report| {
            let (_, told) = report;
            // While Lockdown is off, nothing makes one.
            let is_harmless = |maker: usize| {
                let has_rest = match self.steps[maker] {
                    Step::Ended(i) => self.requests[i].answer.unwrap().end == End::StoppedWithRest,
                    Step::Asked(_) | Step::Sent(_) | Step::Silence | Step::Heard => false,
                };
                // What is told later may show that it was on by then.
                let was_on = makers.iter().any(|(since, later)| *since < maker && *later > maker);
                let known_by = told.map_or(maker, |told| told.max(maker));
                !has_rest && !was_on && self.lockdown_at(known_by) == Some((false, true))
            };
            let is_blocked_after = blocks.iter().any(|(_, at, block)| of(*block) && *at > told);
            let mut makers = makers.iter().map(|(_, maker)| *maker);
            !is_blocked_after && makers.all(|maker| self.is_after(report, maker) || is_harmless(maker))
        })
    }

    /// For each connection that the bridge told of or may have made, whether it may still run: nothing has told of its end.
    fn connections(&self) -> Vec<bool> {
        let runs = |connection| match connection {
            ConnectionState::Connecting | ConnectionState::Reconnecting | ConnectionState::Connected => true,
            ConnectionState::Stopped | ConnectionState::Disconnecting => false,
        };
        let told = self.told.filter(|told| runs(told.connection));
        let made = self.ends().filter(|(_, _, kind, end)| match (kind, end) {
            (ReqKind::Status, End::Told(report)) => runs(report.connection) && self.is_news(*report),
            (ReqKind::Start, End::Runs | End::TriedAgain | End::Unclear | End::Broken) => true,
            _ => false,
        });
        let made = made.map(|(i, at, ..)| (Some(self.sent(i)), Some(at)));
        let is_over = |(since, seen): (Option<usize>, Option<usize>)| {
            self.ends().any(|(i, at, kind, end)| match (kind, end) {
                // It ends what a Connect before it makes.
                (ReqKind::Stop, End::Stopped | End::StoppedWithRest) => Some(at) > since,
                (ReqKind::Start, End::Stopped) => Some(at) > since,
                (ReqKind::Status, End::Told(report)) => {
                    let is_none = report.connection == ConnectionState::Stopped && self.is_news(report);
                    is_none && Some(self.sent(i)) > seen
                }
                _ => false,
            })
        };
        let connections = told.map(|_| (None, None)).into_iter().chain(made);
        connections.map(|connection| !is_over(connection)).collect()
    }

    /// The last Connect or Disconnect that failed and that nobody took back: when, and what a dashboard says of it over the
    /// status line that it can stand for.
    fn failed(&self, tray: &Tray) -> Option<(usize, &'static str, &'static str)> {
        let failed = self.ends().filter_map(|(i, at, kind, _)| {
            let result = &self.requests[i].answer.unwrap().result;
            match kind {
                ReqKind::Start => ((tray.connect_failed)(result) && !self.is_taken_back(i, at)).then_some((
                    at,
                    "Connection failed",
                    "Disconnected",
                )),
                ReqKind::Stop => (tray.disconnect_failed)(result).then_some((at, "Disconnect failed", "Connected")),
                _ => None,
            }
        });
        failed.last()
    }

    /// The rules that what is shown and offered at the end breaks.
    fn broken_rules(&self, snap: &ProxySnapshot, shown: &Shown, tray: &Tray) -> Vec<String> {
        let Shown {
            menu,
            connected_icon,
            dashboard,
        } = shown;
        let mut broken = Vec::new();

        // The connection.
        let (own, text) = (self.own(), self.expected_text());
        let is_stopped = !matches!(
            text,
            "Connecting..." | "Reconnecting..." | "Connected" | "Disconnecting..."
        );
        let blocks = self.blocks();
        let connect_failed = || blocks.iter().filter(|(.., block)| *block == Block::ConnectFailed);
        let is_connect_failed = connect_failed().any(|block| !self.may_be_over(*block));
        let may_have_failed = connect_failed().any(|block| !self.is_over(*block));
        // Why the bridge does not answer is named first.
        let is_named = matches!(text, SILENT | NO_ACCESS | UNREACHED);
        const BLOCKED: &str = "Blocked — connect failed";
        let line = match own {
            Some(own) => own,
            None if is_connect_failed && is_stopped && !is_named => BLOCKED,
            None if may_have_failed && is_stopped && !is_named && menu.status == BLOCKED => BLOCKED,
            None => text,
        };
        if menu.status != line {
            broken.push(format!("the tray says {:?} in place of {line:?}", menu.status));
        }
        let primary = match line {
            "Connecting..." | "Reconnecting..." | "Connected" => Some("Disconnect"),
            NO_ACCESS | UNREACHED if is_connect_failed => Some("Retry"),
            // Either will do.
            NO_ACCESS | UNREACHED if may_have_failed => None,
            "Disconnecting..." | "Disconnected" | CHECKING | NO_ACCESS | UNREACHED => Some("Connect"),
            // It depends on the connection that the bridge fell silent over.
            SILENT => None,
            _ => Some("Retry"),
        };
        if primary.is_some_and(|primary| menu.primary() != primary) {
            broken.push(format!("the tray offers {:?} at {line:?}", menu.primary()));
        }
        if menu.primary() == "Retry" && !may_have_failed {
            broken.push("Retry is offered, and no connect has failed".to_owned());
        }
        if *connected_icon != (text == "Connected") {
            broken.push(format!("the icon says connected={connected_icon} at {text:?}"));
        }
        let is_connection_known = !is_stopped || text == text_of(ConnectionState::Stopped);
        let is_refused = self.is_refused_at(self.steps.len());
        let missing_settings = match text {
            CHECKING => CHECKING,
            NO_ACCESS => crate::bridge_state::PERMISSION_REQUIRED,
            _ if is_connection_known && is_refused => crate::bridge_state::PERMISSION_REQUIRED,
            _ => "Hole's service isn't answering.",
        };
        if dashboard.missing_settings != missing_settings {
            broken.push(format!(
                "the settings page says {:?} at {text:?}",
                dashboard.missing_settings
            ));
        }
        let has_figures = is_connection_known && !is_refused;
        if dashboard.has_figures != has_figures {
            broken.push(format!(
                "the dashboard shows figures={} at {text:?}",
                dashboard.has_figures
            ));
        }
        let failure = self.failed(tray).filter(|(.., over)| own.is_none() && *over == text);
        let word = own.unwrap_or(text);
        let is_shown_right = match failure {
            // The last thing that happened.
            Some((at, failure, _)) if at + 1 == self.steps.len() => dashboard.status == failure,
            Some((at, failure, _)) => {
                let ends_it = |step: &Step| match step {
                    Step::Asked(i) | Step::Sent(i) => is_connect_or_disconnect(self.requests[*i].kind),
                    Step::Ended(_) | Step::Silence | Step::Heard => false,
                };
                let is_over = self.steps[at..].iter().any(ends_it);
                dashboard.status == word || (dashboard.status == failure && !is_over)
            }
            None => dashboard.status == word,
        };
        if !is_shown_right {
            broken.push(format!(
                "the dashboard says {:?} in place of {word:?}",
                dashboard.status
            ));
        }

        // The block.
        // To an account that the bridge has never told anything, nothing is said of a block.
        let mut ends = self.ends();
        let is_told_nothing = self.told.is_none()
            && !ends.any(|(i, at, kind, end)| match end {
                End::Told(_) | End::Runs | End::StoppedWithRest | End::Done => true,
                End::Unclear => kind.touches() == Some(Touched::Lockdown),
                // That a Connect which was taken back made nothing is no news.
                End::Stopped => kind != ReqKind::Start || !self.is_taken_back(i, at),
                _ => false,
            });
        let is_untold = is_told_nothing && text == NO_ACCESS;
        let is_open = snap.block() == HostBlock::Open;
        let is_known_open = self.is_known_none(Block::is_any);
        if (is_open || !menu.offers_unblock()) && !is_untold && !self.may_be_open() {
            broken.push("'no block' is shown, and there may be one".to_owned());
        }
        if !is_open && is_known_open {
            broken.push(
                "a block is possible, though the bridge told of none and nothing since can have made one".to_owned(),
            );
        }
        // While a connect or a disconnect is under way, be it still in the app, only a Lockdown that is known to be off is a
        // reason to hide it: a connect brings its block before it ends.
        let known = self.lockdown_at(self.steps.len());
        let is_under_way = matches!(line, "Connecting..." | "Reconnecting..." | "Disconnecting...");
        if is_under_way && !matches!(known, Some((false, _))) && !menu.offers_unblock() {
            broken.push(format!(
                "Unblock Network is not offered at {line:?}, and Lockdown may be on"
            ));
        }
        let may_bring_one = is_under_way && known != Some((false, true));
        if is_known_open && menu.offers_unblock() && !may_bring_one {
            broken.push("Unblock Network is offered, and nothing is blocked".to_owned());
        }
        for (place, disconnect) in [
            ("the tray", menu.disconnect_beside()),
            ("the dashboard", dashboard.disconnect),
        ] {
            let is_told = !self.are_all_over(Block::is_any);
            match disconnect {
                Some(LIFTS) if !is_told => {
                    broken.push(format!(
                        "{place} says that Disconnect lifts a block, and none was told of"
                    ));
                }
                Some(text) if text != LIFTS && !self.all_may_be_over(Block::is_any) => {
                    broken.push(format!(
                        "{place} does not say that Disconnect lifts the block that was told of"
                    ));
                }
                _ => {}
            }
        }

        // Lockdown.
        let (item, ticked, clickable) = menu.lockdown;
        let (shown, is_warning) = match item {
            "Lockdown: Unknown" => (None, false),
            "Lockdown" => (Some(false), false),
            "Lockdown: On" => (Some(true), false),
            "Lockdown: On (warning: not engaged)" => (Some(true), true),
            other => unreachable!("{other}"),
        };
        if (ticked, clickable) != (shown == Some(true), shown.is_some()) {
            broken.push(format!("{item:?} has ticked={ticked} and clickable={clickable}"));
        }
        match (shown, known) {
            (Some(shown), None) => broken.push(format!("Lockdown is shown as {shown}, and it may be another")),
            (Some(shown), Some((known, _))) if shown != known => {
                broken.push(format!("Lockdown is shown as {shown}, and the bridge said {known}"));
            }
            (None, Some((known, true))) => {
                broken.push(format!("Lockdown is shown as unknown, and the bridge said {known}"));
            }
            _ => {}
        }
        let is_known_off = self.is_known_none(Block::is_of_the_kill_switch);
        if is_warning && !is_known_off && !self.may_be_none(Block::is_of_the_kill_switch) {
            broken.push("Lockdown is said not to be engaged, and it may be".to_owned());
        }
        if shown == Some(true) && !is_warning && is_known_off {
            broken.push("Lockdown is said to be engaged, and the bridge told that it is not".to_owned());
        }

        let last = self.ends().last();
        // A Status that is newer than every event is shown as it is.
        if let Some((i, at, ReqKind::Status, End::Told(report))) = last {
            let others = |step: &Step| !matches!(step, Step::Heard);
            let is_newest = match self.steps.iter().rposition(|s| others(s) && *s != Step::Ended(i)) {
                Some(before) if self.steps[before] == Step::Silence => {
                    at > before && !self.steps[self.sent(i) + 1..before].iter().any(others)
                }
                before => before == Some(self.sent(i)),
            };
            let shown = (snap.lockdown.shown(), snap.cover, snap.blocked_until_connected);
            let told = (Some(report.lockdown), Some(report.cover), report.blocked);
            if is_newest && shown != told {
                broken.push("a newer Status does not win".to_owned());
            }
        }

        // What may still run can be disconnected, unless a Disconnect is under way or the status line names why the bridge
        // cannot be asked.
        let connections = self.connections();
        let is_exempt = matches!(text, UNREACHED | NO_ACCESS | "Disconnecting...") || line == "Disconnecting...";
        for (place, is_offered) in [
            ("the tray", menu.offers_disconnect()),
            (
                "the dashboard",
                dashboard.power_button_disconnects || dashboard.disconnect.is_some(),
            ),
        ] {
            if connections.contains(&true) && !is_offered && !is_exempt {
                broken.push(format!(
                    "{place} offers no Disconnect of what may still run, at {text:?}"
                ));
            }
            let is_for_a_block = snap.block().escapes().disconnect;
            let is_over =
                connections.is_empty() || self.connection_at(self.steps.len()).0 == Some(ConnectionState::Stopped);
            if is_over && is_offered && !is_for_a_block && own.is_none() && !is_ending(snap) {
                broken.push(format!("{place} offers a Disconnect of nothing, at {text:?}"));
            }
        }
        broken
    }
}

fn is_connect_or_disconnect(kind: ReqKind) -> bool {
    matches!(kind, ReqKind::Start | ReqKind::Stop)
}

/// Whether the bridge last told that it was ending a connection.
fn is_ending(snap: &ProxySnapshot) -> bool {
    snap.told == Some(ConnectionState::Disconnecting)
}

fn text_of(connection: ConnectionState) -> &'static str {
    match connection {
        ConnectionState::Stopped => "Disconnected",
        ConnectionState::Connecting => "Connecting...",
        ConnectionState::Reconnecting => "Reconnecting...",
        ConnectionState::Connected => "Connected",
        ConnectionState::Disconnecting => "Disconnecting...",
    }
}

// The tables ==========================================================================================================

fn tolds(reports: &[Report]) -> Vec<Option<Report>> {
    reports.iter().copied().map(Some).chain([None]).collect()
}

/// The reports that this command tells apart, of all that the bridge can send. Two are one if the same is shown with both in
/// each order with the command, as what the bridge told before and as what a Status tells beside it.
async fn reports_told_apart(tray: &Tray, commands: &[Request<'_>]) -> Vec<Report> {
    let mut kept: Vec<(Report, Vec<Shown>)> = Vec::new();
    for report in Report::every() {
        let answer = report.told();
        let status = Request::ended(&answer);
        let mut shown = Vec::new();
        for command in commands {
            let (requests, steps) = ([*command, status], command.steps(0));
            let orders = interleaved(&steps, &status.steps(1));
            let orders = orders.iter().map(|order| (None, order)).chain([(Some(report), &steps)]);
            for ((told, steps), mode) in orders.flat_map(|order| [Mode::NamedAtOnce, Mode::Update].map(|m| (order, m)))
            {
                let case = Case {
                    told,
                    requests: &requests,
                    steps,
                    mode,
                };
                shown.push(tray.show(&case.carry_out(tray).await));
            }
        }
        if !kept.iter().any(|(_, other)| *other == shown) {
            kept.push((report, shown));
        }
    }
    kept.into_iter().map(|(report, _)| report).collect()
}

/// Each report that the bridge can send, before and beside each other one, in each order of a Status and this command.
pub(crate) async fn a_status_and_this_command(tray: &Tray, kind: ReqKind) -> Findings<'_> {
    let answers = every_answer().await;
    let commands = Request::each(kind, &one_of_each(&answers));
    let reports = reports_told_apart(tray, &commands).await;
    let statuses: Vec<_> = reports.iter().copied().map(Report::told).collect();
    let tolds = tolds(&reports);
    let mut findings = Findings::new(tray);
    for command in &commands {
        findings.check(&[*command], &command.steps(0), &tolds).await;
        for status in &statuses {
            let status = Request::ended(status);
            for steps in interleaved(&command.steps(0), &status.steps(1)) {
                findings.check(&[*command, status], &steps, &tolds).await;
            }
        }
    }
    findings
}

/// With each answer that the bridge can give and each order of the two.
pub(crate) async fn a_status_and_a_request(tray: &Tray) -> Findings<'_> {
    let answers = every_answer().await;
    let tolds = tolds(&FEW_REPORTS);
    let (statuses, others): (Vec<_>, Vec<_>) = answers.iter().partition(|a| a.kind == ReqKind::Status);
    let statuses: Vec<_> = statuses.into_iter().map(Request::ended).collect();
    let others: Vec<_> = others.into_iter().collect();
    let mut findings = Findings::new(tray);
    for status in &statuses {
        findings.check(&[*status], &status.steps(0), &tolds).await;
    }
    for kind in COMMANDS {
        for command in Request::each(kind, &others) {
            findings.check(&[command], &command.steps(0), &tolds).await;
            for status in &statuses {
                for steps in interleaved(&command.steps(0), &status.steps(1)) {
                    findings.check(&[command, *status], &steps, &tolds).await;
                }
            }
        }
    }
    // They share the connection of the Status, which carries one request at a time.
    let in_turn = others
        .iter()
        .filter(|a| a.kind == ReqKind::Other)
        .map(|a| Request::ended(a));
    for first in in_turn.chain(statuses.iter().copied()) {
        for status in &statuses {
            let steps = [first.steps(0), status.steps(1)].concat();
            findings.check(&[first, *status], &steps, &tolds).await;
            let steps = [status.steps(1), first.steps(0)].concat();
            findings.check(&[first, *status], &steps, &tolds).await;
        }
    }
    findings
}

/// A silence or an answer that tells nothing, before and after each step.
///
/// Left out are a request that was never sent, which changes nothing, and a Status that broke off, which is to the app one
/// that did not reach the bridge.
pub(crate) async fn a_silence_or_another_answer(tray: &Tray, kind: ReqKind) -> Findings<'_> {
    let answers = every_answer().await;
    let mut each = one_of_each(&answers);
    each.retain(|answer| match answer.end {
        End::Unsent => false,
        End::Broken => answer.kind != ReqKind::Status,
        _ => true,
    });
    let tolds = tolds(&FEW_REPORTS);
    let statuses: Vec<_> = Request::each(ReqKind::Status, &each);
    let statuses: Vec<_> = statuses.into_iter().filter(|status| status.answer.is_some()).collect();
    let mut findings = Findings::new(tray);
    for request in Request::each(kind, &each) {
        let mut orders = Vec::new();
        for status in &statuses {
            let both = match kind {
                ReqKind::Status => vec![[request.steps(0), status.steps(1)].concat()],
                _ => interleaved(&request.steps(0), &status.steps(1)),
            };
            orders.extend(both.into_iter().map(|steps| (vec![request, *status], steps)));
        }
        orders.push((vec![request], request.steps(0)));
        for (requests, steps) in orders {
            for more in [
                &[Step::Heard][..],
                &[Step::Silence],
                &[Step::Silence, Step::Heard],
                &[Step::Heard, Step::Silence],
            ] {
                for steps in interleaved(&steps, more) {
                    findings.check(&requests, &steps, &tolds).await;
                }
            }
        }
    }
    findings
}

/// Of two commands the person can ask for the second while the first is under way, which may take it back.
///
/// Left out is what acts as another that is in: a request that was never sent, which changes nothing, and a Status that broke
/// off or was unclear, which [`a_status_and_a_request`] has beside each command. That the service manager is asked late
/// changes only which name of an unreached bridge is shown in the end, and [`a_silence_or_another_answer`] has that.
pub(crate) async fn a_status_and_two_commands(tray: &Tray, first: ReqKind) -> Findings<'_> {
    let answers = every_answer().await;
    let mut each = one_of_each(&answers);
    each.retain(|answer| match answer.kind {
        ReqKind::Status => matches!(answer.end, End::Told(_) | End::Refused),
        _ => answer.end != End::Unsent,
    });
    let tolds = tolds(&FEW_REPORTS);
    let mut findings = Findings::new(tray);
    findings.late = false;
    for second in COMMANDS {
        for first in Request::each(first, &each) {
            for second in Request::each(second, &each) {
                for order in orders_of_two(first, second) {
                    findings.check(&[first, second], &order, &tolds).await;
                    for status in each.iter().filter(|a| a.kind == ReqKind::Status) {
                        let status = Request::ended(status);
                        for steps in interleaved(&order, &status.steps(2)) {
                            findings.check(&[first, second, status], &steps, &tolds).await;
                        }
                    }
                }
            }
        }
    }
    findings
}

/// The answer to a Status that was sent before the bridge refused this account and that comes after that, beside this
/// command of an elevated run.
pub(crate) async fn a_late_status_and_an_elevated_command(tray: &Tray, kind: ReqKind) -> Findings<'_> {
    let answers = every_answer().await;
    let each = one_of_each(&answers);
    let tolds = tolds(&FEW_REPORTS);
    let statuses = each.iter().filter(|a| matches!(a.end, End::Told(_)));
    let statuses: Vec<_> = statuses.map(|a| Request::ended(a)).collect();
    let refusals = each
        .iter()
        .filter(|a| a.end == End::Refused && COMMANDS.contains(&a.kind));
    let commands = Request::each(kind, &each).into_iter().filter(|command| {
        // The helper reports only what the bridge answered.
        let is_reported = command.answer.is_none_or(|answer| answer.end.is_answer());
        is_reported && !command.is_held
    });
    let commands = commands.map(|command| Request {
        is_elevated: true,
        ..command
    });
    let commands: Vec<_> = commands.collect();
    let mut findings = Findings::new(tray);
    for refused in refusals.map(|a| Request::ended(a)) {
        for (status, command) in statuses.iter().flat_map(|s| commands.iter().map(move |c| (*s, *c))) {
            for before in [[Step::Sent(0), Step::Sent(1)], [Step::Sent(1), Step::Sent(0)]] {
                for after in interleaved(&[Step::Ended(0)], &command.steps(2)) {
                    let steps = [&before[..], &[Step::Ended(1)], &after].concat();
                    findings.check(&[status, refused, command], &steps, &tolds).await;
                }
            }
        }
    }
    findings
}
