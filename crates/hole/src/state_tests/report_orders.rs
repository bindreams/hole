//! Every order of a Status with the requests and events that can make a report old, and what is shown and offered after
//! it. What is expected comes from the rules in [`Case::broken_rules`], which know nothing of how the app counts.

use super::*;
use crate::asked::{AskedDisconnect, AskedUnblock, OpenDisconnect};

// What a request can be answered ======================================================================================

/// What a Status tells of the connection, of Lockdown and of a block.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Report {
    connection: ConnectionState,
    lockdown: bool,
    block: bool,
}

const fn report(connection: ConnectionState, lockdown: bool, block: bool) -> Report {
    Report {
        connection,
        lockdown,
        block,
    }
}

const REPORTS: [Report; 8] = [
    report(ConnectionState::Stopped, true, true),
    report(ConnectionState::Stopped, true, false),
    report(ConnectionState::Stopped, false, false),
    report(ConnectionState::Connected, true, true),
    report(ConnectionState::Connected, true, false),
    report(ConnectionState::Connected, false, false),
    report(ConnectionState::Connecting, true, false),
    report(ConnectionState::Disconnecting, true, true),
];

/// The reports where the order is what varies: a connection and none, Lockdown on and off, and no block, which is what an
/// event can make old. The values of a report do not count in which one is newer.
const FEW_REPORTS: [Report; 2] = [REPORTS[1], REPORTS[5]];

impl Report {
    fn cover(self) -> CoverPresence {
        match self.block {
            true => CoverPresence::Live,
            false => CoverPresence::Absent,
        }
    }

    fn answer(self) -> Result<BridgeResponse, ClientError> {
        Ok(status_of(self.connection, self.lockdown, self.cover(), false))
    }
}

/// What the end of a request tells.
#[derive(Debug, Clone, Copy, PartialEq)]
enum End {
    /// A Status tells this.
    Told(Report),
    /// The Connect has made a connection, or found one.
    Runs,
    /// Nothing runs: the Connect has failed, or the Disconnect was carried out.
    Stopped,
    /// The Disconnect has ended the connection and may have left a block.
    StoppedWithRest,
    /// The Unblock or the change of Lockdown was carried out.
    Done,
    /// The bridge answered, and did not say what became of the request, or nothing of the connection and the block.
    Unclear,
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
        let told = |connection| only(&[Status], Self::Told(report(connection, false, false)));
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
            Outcome::StatusDisconnecting => told(ConnectionState::Disconnecting),
            Outcome::BridgeError => only(&[Status, Unblock, LockdownOn, LockdownOff, Other], Self::Unclear),
            Outcome::StopIncomplete => only(&[Stop], Self::StoppedWithRest),
            Outcome::StopFailed => only(&[Stop], Self::Unclear),
            Outcome::StartCancelled => only(&[Start], Self::Stopped),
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
            Outcome::Withdrawn => only(&[LockdownOn], Self::Unclear),
        }
    }

    fn is_answer(self) -> bool {
        match self {
            Self::Told(_) => true,
            Self::Runs => true,
            Self::Stopped => true,
            Self::StoppedWithRest => true,
            Self::Done => true,
            Self::Unclear => true,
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
    answers.extend(REPORTS.map(|report| Answer {
        kind: ReqKind::Status,
        end: End::Told(report),
        result: report.answer(),
    }));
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
}

impl<'a> Request<'a> {
    fn ended(answer: &'a Answer) -> Self {
        Self {
            kind: answer.kind,
            answer: Some(answer),
        }
    }

    /// Its steps, as the request number `i`.
    fn steps(&self, i: usize) -> Vec<Step> {
        match self.answer {
            Some(_) => vec![Step::Sent(i), Step::Ended(i)],
            None => vec![Step::Sent(i)],
        }
    }

    /// The command of this `kind`, under way and with each of these answers.
    fn each(kind: ReqKind, answers: &[&'a Answer]) -> Vec<Self> {
        let ended = answers.iter().filter(|answer| answer.kind == kind);
        let under_way = Self { kind, answer: None };
        ended.map(|answer| Self::ended(answer)).chain([under_way]).collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Step {
    /// The person asks for this one of the requests, and it is sent.
    Sent(usize),
    Ended(usize),
    Silence,
    /// Another request is answered, which says nothing of the connection or the block.
    Heard,
}

/// Every order of the steps of both that keeps the order of each.
fn interleaved(a: &[Step], b: &[Step]) -> Vec<Vec<Step>> {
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
        let is_first_over = at(Step::Ended(0)).is_some_and(|ended| Some(ended) < at(Step::Sent(1)));
        is_first_over || (goes_beside && at(Step::Sent(0)) < at(Step::Sent(1)))
    });
    orders
}

/// When the service manager names the state of a bridge that was not reached, and whether an update is under way.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Mode {
    NamedAtOnce,
    /// After the last step.
    NamedLate,
    Update,
}

/// The tray, which the library does not have.
pub(crate) struct Tray {
    /// Whether the menu has a Disconnect.
    pub(crate) offers_disconnect: fn(&ProxySnapshot) -> bool,
    /// Whether the person is told that a Connect, or a Disconnect, with this answer has failed.
    pub(crate) connect_failed: fn(&Result<BridgeResponse, ClientError>) -> bool,
    pub(crate) disconnect_failed: fn(&Result<BridgeResponse, ClientError>) -> bool,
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
            is_about_the_connection(request.kind) && matches!(end, Some(End::NotReached | End::Broken))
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
                for rule in case.broken_rules(&snap, self.tray) {
                    let found = self.wrong.entry(rule).or_default();
                    found.orders += 1;
                    if found.orders == 1 || steps.len() < found.steps {
                        found.steps = steps.len();
                        found.example = format!("{case}\n    shown: {snap:?}");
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
    fn of(kind: ReqKind, asks: &Asks) -> Self {
        let ask = |ask| {
            let mut asked = asks.ask(ask);
            asked.let_out().unwrap();
            Self::Asked(asked)
        };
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

fn is_about_the_connection(kind: ReqKind) -> bool {
    matches!(kind, ReqKind::Status | ReqKind::Start | ReqKind::Stop)
}

impl Case<'_> {
    async fn carry_out(&self, tray: &Tray) -> ProxySnapshot {
        let nowhere = PathBuf::new;
        let link = BridgeLink::with_service_log_dir(nowhere(), nowhere(), noop_hook(), stopped_service());
        let begin = |kind| {
            let decision = match self.mode {
                Mode::Update => CutoverDecision::Mask,
                Mode::NamedAtOnce | Mode::NamedLate => CutoverDecision::PassThrough,
            };
            link.begin_under(kind, decision)
        };
        if let Some(told) = self.told {
            link.cell()
                .commit_status(told.connection, None, told.lockdown, standing(told.cover()), false);
        }
        let mut under_way: Vec<_> = self.requests.iter().map(|_| None).collect();
        let mut unnamed = Vec::new();
        for step in self.steps {
            match *step {
                Step::Sent(i) => {
                    let kind = self.requests[i].kind;
                    under_way[i] = Some((Held::of(kind, link.asks()), begin(kind)));
                }
                Step::Ended(i) => {
                    let (mut held, start) = under_way[i].take().unwrap();
                    let Answer { kind, result, .. } = self.requests[i].answer.unwrap();
                    let asked = match &mut held {
                        Held::Asked(asked) => {
                            asked.came_back(SendEnd::of(result));
                            Some(&*asked)
                        }
                        Held::Disconnect(_) | Held::Unblock { .. } | Held::Nothing => None,
                    };
                    match link.record(*kind, start, result, asked) {
                        Some(unreached) if self.mode == Mode::NamedLate => unnamed.push(unreached),
                        Some(unreached) => link.finish_unreached(unreached).await,
                        None => {}
                    }
                    match held {
                        Held::Asked(asked) => {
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
            Step::Sent(_) | Step::Silence | Step::Heard => None,
        })
    }

    fn ends(&self) -> impl Iterator<Item = (usize, usize, ReqKind, End)> + '_ {
        self.ends_until(self.steps.len())
    }

    /// Whether the person took this Connect back before the step `until`.
    fn is_taken_back(&self, connect: usize, until: usize) -> bool {
        let after = &self.steps[self.sent(connect) + 1..until];
        after.iter().any(|step| match step {
            Step::Sent(i) => matches!(self.requests[*i].kind, ReqKind::Stop | ReqKind::Unblock),
            Step::Ended(_) | Step::Silence | Step::Heard => false,
        })
    }

    /// Whether what this request told of the connection when it ended is newer than the event at the step `event`. The
    /// bridge may have answered a Status, and a Connect that was taken back, before the event.
    fn is_newer_than(&self, request: usize, event: usize) -> bool {
        let ended = self.at(Step::Ended(request)).unwrap();
        let stands = match self.requests[request].kind {
            ReqKind::Stop => true,
            ReqKind::Start => !self.is_taken_back(request, ended),
            _ => false,
        };
        event == ended || self.sent(request) > event || (stands && ended > event)
    }

    /// Whether a Status that tells this is news. During an update one that tells of no connection is none.
    fn is_news(&self, report: Report) -> bool {
        report.connection == ConnectionState::Connected || self.mode != Mode::Update
    }

    // The rules -------------------------------------------------------------------------------------------------------

    /// The status line is what the last step that says anything of the bridge says. Once the bridge has answered anything,
    /// that is the newest connection that it told of, unless something that can have changed it came later.
    fn expected_text(&self) -> &'static str {
        const CHECKING: &str = "Checking status...";
        const UNREACHED: &str = "Bridge stopped";
        // `None` for an answer.
        let word = |step: &Step| match step {
            Step::Sent(_) => None,
            Step::Silence => Some(Some("Bridge not responding")),
            Step::Heard => Some(None),
            Step::Ended(i) => {
                let Answer { kind, end, .. } = self.requests[*i].answer.unwrap();
                match end {
                    _ if end.is_answer() => Some(None),
                    _ if !is_about_the_connection(*kind) => None,
                    End::Refused => Some(Some("No access to the bridge")),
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
        // The service manager is asked last, and no silence answers for it.
        let last_exchange = words.iter().rev().find(|(at, _)| self.steps[*at] != Step::Silence);
        if self.mode == Mode::NamedLate && last_exchange.is_some_and(|(_, word)| *word == Some(UNREACHED)) {
            return UNREACHED;
        }
        let heard = match words.last() {
            Some((_, Some(text))) => return text,
            Some((at, None)) => *at,
            None => return self.told.map_or(CHECKING, |told| text_of(told.connection)),
        };

        let can_change = |kind, end: End| end.is_break() || (is_connect_or_disconnect(kind) && end.is_answer());
        let changes = self
            .ends_until(heard)
            .filter(|(_, _, kind, end)| can_change(*kind, *end));
        let changes: Vec<_> = changes.map(|(_, at, ..)| at).collect();
        let told = self.ends_until(heard).filter_map(|(i, _, _, end)| match end {
            End::Told(report) if self.is_news(report) => Some((i, report.connection)),
            End::Runs => Some((i, ConnectionState::Connected)),
            End::Stopped | End::StoppedWithRest => Some((i, ConnectionState::Stopped)),
            _ => None,
        });
        let current = told.filter(|(i, _)| changes.iter().all(|change| self.is_newer_than(*i, *change)));
        let since = words.iter().rev().find(|(_, word)| word.is_some()).map(|(at, _)| *at);
        let is_status_answered = self
            .ends_until(heard)
            .any(|(_, at, kind, end)| kind == ReqKind::Status && end.is_answer() && Some(at) > since);
        match (current.last(), self.told) {
            (Some((_, connection)), _) => text_of(connection),
            (None, Some(told)) if changes.is_empty() => text_of(told.connection),
            // A Status that tells nothing counts as: nothing runs.
            (None, None) if changes.is_empty() && is_status_answered => text_of(ConnectionState::Stopped),
            (None, _) => CHECKING,
        }
    }

    /// Whether Lockdown is off: nothing that can have turned it on is newer than what says so.
    fn is_lockdown_off(&self, snap: &ProxySnapshot) -> bool {
        let mut turned_on = Vec::new();
        let mut is_under_way = false;
        for (i, request) in self.requests.iter().enumerate() {
            let may_have = match request.answer.map(|answer| answer.end) {
                None => true,
                Some(End::Done | End::Unclear | End::Broken) => true,
                Some(_) => false,
            };
            if request.kind == ReqKind::LockdownOn && may_have {
                is_under_way |= request.answer.is_none() || self.at(Step::Ended(i)).is_none();
                turned_on.push(self.sent(i));
                turned_on.extend(self.at(Step::Ended(i)));
            }
        }
        let is_after_all = |at: usize| turned_on.iter().all(|on| at > *on);
        let is_told = turned_on.is_empty()
            || self.ends().any(|(i, at, kind, end)| match (kind, end) {
                (ReqKind::Status, End::Told(report)) => !report.lockdown && is_after_all(self.sent(i)),
                (ReqKind::LockdownOff, End::Done) => is_after_all(at),
                // A change that is under way is the next to tell.
                (ReqKind::Stop, End::Stopped) => is_under_way && is_after_all(at),
                // The bridge refuses what an Unblock took back.
                (ReqKind::Unblock, End::Done) => self.sent(i) > turned_on[0],
                _ => false,
            });
        snap.lockdown == Some(false) && is_told
    }

    /// Whether the newest that is known of a block is that there is none: it is from after everything that can have made one.
    fn is_known_open(&self) -> bool {
        let mut makers = Vec::new();
        for (at, step) in self.steps.iter().enumerate() {
            let may_make = match step {
                Step::Sent(i) => matches!(self.requests[*i].kind, ReqKind::Start | ReqKind::LockdownOn),
                Step::Ended(i) => {
                    let Answer { kind, end, .. } = self.requests[*i].answer.unwrap();
                    end.is_break() || (COMMANDS.contains(kind) && end.is_answer())
                }
                Step::Silence => true,
                Step::Heard => false,
            };
            if may_make {
                makers.push(at);
            }
        }
        // What a silent bridge answers in the end is newer than its silence.
        let is_told_after = |sent: usize, ended: usize, maker: usize| {
            sent > maker || (self.steps[maker] == Step::Silence && ended > maker)
        };
        let is_told = self.ends().any(|(i, at, kind, end)| match (kind, end) {
            (ReqKind::Status, End::Told(report)) => {
                let is_newest = makers.iter().all(|maker| is_told_after(self.sent(i), at, *maker));
                !report.block && self.is_news(report) && is_newest
            }
            // Each releases every block.
            (ReqKind::Stop, End::Stopped) => makers.iter().all(|maker| at >= *maker),
            (ReqKind::Unblock | ReqKind::LockdownOff, End::Done) => makers.iter().all(|maker| at >= *maker),
            _ => false,
        });
        is_told || (makers.is_empty() && self.told.is_some_and(|told| !told.block))
    }

    /// For each connection that the bridge told of or may have made, whether it may still run: nothing has told of its end.
    fn connections(&self) -> Vec<bool> {
        let runs = |connection| matches!(connection, ConnectionState::Connecting | ConnectionState::Connected);
        let told = self.told.filter(|told| runs(told.connection));
        let made = self.ends().filter(|(_, _, kind, end)| match (kind, end) {
            (ReqKind::Status, End::Told(report)) => runs(report.connection) && self.is_news(*report),
            (ReqKind::Start, End::Runs | End::Unclear | End::Broken) => true,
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

    /// The rules that what is shown and offered at the end breaks.
    fn broken_rules(&self, snap: &ProxySnapshot, tray: &Tray) -> Vec<String> {
        let mut broken = Vec::new();
        let (text, expected) = (snap.bridge.status_text(), self.expected_text());
        if text != expected {
            broken.push(format!("{text:?} is shown in place of {expected:?}"));
        }

        // No "no block" from before an event that can have made one. While Lockdown is off, only a Disconnect that has left
        // one says so.
        let last = self.ends().last();
        let has_rest = last.is_some_and(|(.., end)| end == End::StoppedWithRest);
        // To an account that the bridge has never admitted, nothing is said of a block.
        let is_told_nothing = snap.told.is_none() && snap.cover.is_none() && text == "No access to the bridge";
        let is_open = snap.block() == HostBlock::Open && !is_told_nothing;
        if is_open && !self.is_known_open() && (has_rest || !self.is_lockdown_off(snap)) {
            broken.push("'no block' from before an event that can have made one".to_owned());
        }

        // While a change is under way, the setting is shown as it was.
        let is_changing = self
            .requests
            .iter()
            .enumerate()
            .any(|(i, request)| request.kind == ReqKind::LockdownOn && self.at(Step::Ended(i)).is_none());
        if snap.lockdown == Some(false) && !is_changing && !self.is_lockdown_off(snap) {
            broken.push("\"Lockdown off\" from before a request that can have turned it on".to_owned());
        }

        // A Status that is newer than every event is shown as it is.
        if let Some((i, at, ReqKind::Status, End::Told(report))) = last {
            let others = |step: &Step| matches!(step, Step::Sent(_) | Step::Ended(_) | Step::Silence);
            let is_newest = match self.steps.iter().rposition(|s| others(s) && *s != Step::Ended(i)) {
                Some(before) if self.steps[before] == Step::Silence => {
                    at > before && !self.steps[self.sent(i) + 1..before].iter().any(others)
                }
                before => before == Some(self.sent(i)),
            };
            let shown = (snap.lockdown, snap.cover);
            if is_newest && self.is_news(report) && shown != (Some(report.lockdown), Some(standing(report.cover()))) {
                broken.push("a newer Status does not win".to_owned());
            }
        }

        // What the last change of Lockdown did is not taken back by an older Status.
        if let Some((i, at, kind, _)) = self.ends().filter(|(.., end)| *end == End::Done).last() {
            // The bridge refuses what an Unblock took back, so it has turned it on before that.
            let unblocked = self
                .ends()
                .find(|(j, _, by, end)| (*by, *end) == (ReqKind::Unblock, End::Done) && self.sent(*j) > self.sent(i));
            let changed = unblocked.map_or(at, |(_, at, ..)| at);
            let is_told_since = self
                .ends()
                .any(|(j, .., end)| matches!(end, End::Told(_)) && self.sent(j) > changed);
            let is_on = kind == ReqKind::LockdownOn && unblocked.is_none();
            let is_left_open = snap.lockdown.is_none()
                && self.ends().any(|(_, at, kind, end)| {
                    kind == ReqKind::LockdownOn && matches!(end, End::Unclear | End::Broken) && at > changed
                });
            if !is_told_since && !is_left_open && snap.lockdown != Some(is_on) {
                broken.push("what a request did to Lockdown is taken back".to_owned());
            }
        }

        // What may still run can be disconnected, unless a Disconnect is under way or the status line names why the bridge
        // cannot be asked.
        let connections = self.connections();
        let is_exempt = snap.own == Some(OwnChange::Disconnecting)
            || matches!(text, "Bridge stopped" | "No access to the bridge" | "Disconnecting...");
        for (place, is_offered) in [
            ("the tray", (tray.offers_disconnect)(snap)),
            ("the dashboard", dashboard_offers_disconnect(snap)),
        ] {
            if connections.contains(&true) && !is_offered && !is_exempt {
                broken.push(format!(
                    "{place} offers no Disconnect of what may still run, at {text:?}"
                ));
            }
            let is_for_a_block = snap.block().escapes().disconnect;
            if connections.is_empty() && is_offered && !is_for_a_block && snap.own.is_none() && !is_ending(snap) {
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
        ConnectionState::Connected => "Connected",
        ConnectionState::Disconnecting => "Disconnecting...",
    }
}

/// Whether a dashboard has a way to disconnect: `commandFor` and `offersDisconnect` in `ui/connection-state.ts`.
fn dashboard_offers_disconnect(snap: &ProxySnapshot) -> bool {
    let wire = ProxySnapshotWire::from(snap.clone());
    let is_beside_connect = wire.disconnect_lifts_block || wire.may_still_run;
    match wire.state {
        ShownConnection::Stopped => is_beside_connect,
        ShownConnection::ConnectFailed => is_beside_connect,
        ShownConnection::Checking => is_beside_connect,
        ShownConnection::Connecting => true,
        ShownConnection::Connected => true,
        ShownConnection::Disconnecting => true,
        ShownConnection::DisconnectFailed => true,
        ShownConnection::Silent => true,
    }
}

// The tables ==========================================================================================================

fn tolds(reports: &[Report]) -> Vec<Option<Report>> {
    reports.iter().copied().map(Some).chain([None]).collect()
}

/// With each answer that the bridge can give, each report and each order of the two.
pub(crate) async fn a_status_and_a_request(tray: &Tray) -> Findings<'_> {
    let answers = every_answer().await;
    let tolds = tolds(&REPORTS);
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
pub(crate) async fn a_silence_or_another_answer(tray: &Tray) -> Findings<'_> {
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
    for kind in COMMANDS.into_iter().chain([ReqKind::Status]) {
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
    }
    findings
}

/// Of two commands the person can ask for the second while the first is under way, which may take it back.
///
/// Left out is what acts as another that is in: a request that was never sent, which changes nothing, and a Status that broke
/// off or was unclear, which [`a_status_and_a_request`] has beside each command. That the service manager is asked late
/// changes only which name of an unreached bridge is shown in the end, and [`a_silence_or_another_answer`] has that.
pub(crate) async fn a_status_and_two_commands(tray: &Tray) -> Findings<'_> {
    let answers = every_answer().await;
    let mut each = one_of_each(&answers);
    each.retain(|answer| match answer.kind {
        ReqKind::Status => matches!(answer.end, End::Told(_) | End::Refused),
        _ => answer.end != End::Unsent,
    });
    let tolds = tolds(&FEW_REPORTS);
    let mut findings = Findings::new(tray);
    findings.late = false;
    for (first, second) in COMMANDS.into_iter().flat_map(|a| COMMANDS.map(|b| (a, b))) {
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
