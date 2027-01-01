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
            Outcome::Withdrawn => only(&[LockdownOn], Self::TakenBack),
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
    /// Whether the menu has an Unblock Network.
    pub(crate) offers_unblock: fn(&ProxySnapshot) -> bool,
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

    /// The requests of this `kind` that have been sent and not answered.
    fn under_way(&self, kind: ReqKind) -> impl Iterator<Item = usize> + '_ {
        (0..self.requests.len()).filter(move |i| self.requests[*i].kind == kind && self.at(Step::Ended(*i)).is_none())
    }

    /// The Lockdown setting as the newest word says it at the step `until`, and whether that is certain: a change that left
    /// open whether it was carried out, and would have made it the same, makes it uncertain. `None` if nobody told of it, or
    /// if such a change may have made it another. A change that is under way has changed nothing yet.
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

        // For each word: the step from which on it is true, when it came, the value, and the change that it is of.
        let told = self.ends_until(until).filter_map(|(i, at, _, end)| match end {
            End::Told(report) if self.is_news(report) => Some((Some(self.sent(i)), at, report.lockdown, None)),
            _ => None,
        });
        let words = self.told.map(|told| (None, 0, told.lockdown, None)).into_iter();
        let words = words
            .chain(told)
            .chain(done().map(|change| (Some(change.at), change.at, change.turns, Some(change.request))));
        let is_newer = |change: &Change, since: Option<usize>, by: Option<usize>| {
            // The bridge may have carried out the Unblock that took it back after it.
            let took_it_back = by.is_some_and(|by| {
                let kinds = (self.requests[by].kind, self.requests[change.request].kind);
                kinds == (ReqKind::LockdownOn, ReqKind::Unblock) && self.sent(change.request) > self.sent(by)
            });
            by != Some(change.request) && (Some(change.at) > since || took_it_back)
        };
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
                Step::Sent(_) | Step::Heard => return None,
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
                (ReqKind::Start, End::Stopped) => {
                    let before = self.connection_at(at - 1).0;
                    !self.is_disconnected(i, at) || before != Some(ConnectionState::Stopped)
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

    /// The reports that there is no block: from which step on each is true, and when it came.
    fn reports_of_none(&self) -> Vec<(Option<usize>, Option<usize>)> {
        let first = self.told.filter(|told| !told.block).map(|_| (None, None));
        let later = self.ends().filter_map(|(i, at, kind, end)| match (kind, end) {
            (ReqKind::Status, End::Told(report)) if !report.block && self.is_news(report) => {
                Some((Some(self.sent(i)), Some(at)))
            }
            _ => self.is_release(at).then_some((Some(at), Some(at))),
        });
        first.into_iter().chain(later).collect()
    }

    /// Whether there may be no block, as far as is known: no command under way can make one, and a report of none is from
    /// after everything that can have made one, or Lockdown is off.
    fn may_be_open(&self) -> bool {
        let end = self.steps.len();
        let is_off = matches!(self.lockdown_at(end), Some((false, _)));
        let is_turned_on = self
            .under_way(ReqKind::LockdownOn)
            .any(|on| !self.is_unblocked(on, end));
        let is_connecting = self
            .under_way(ReqKind::Start)
            .any(|start| !self.is_disconnected(start, end));
        if is_turned_on || (is_connecting && !is_off) {
            return false;
        }
        // What a silent bridge answers in the end is newer than its silence.
        let is_newer = |(since, told): (Option<usize>, Option<usize>), maker: usize| {
            since >= Some(maker) || (self.steps[maker] == Step::Silence && told > Some(maker))
        };
        let makers = self.makers();
        let mut reports = self.reports_of_none().into_iter();
        let has_rest = self.ends().last().is_some_and(|(.., end)| end == End::StoppedWithRest);
        (is_off && !has_rest) || reports.any(|report| makers.iter().all(|(maker, _)| is_newer(report, *maker)))
    }

    /// Whether the bridge told that there is no block, and nothing since can have made one. Every command that the bridge may
    /// have read and has not answered counts as one that can.
    fn is_known_open(&self) -> bool {
        if COMMANDS.iter().any(|kind| self.under_way(*kind).next().is_some()) {
            return false;
        }
        let makers = self.makers();
        let is_kept_over = |told: usize| {
            let has_rest = match self.steps[told] {
                Step::Ended(i) => self.requests[i].answer.unwrap().end == End::StoppedWithRest,
                Step::Sent(_) | Step::Silence | Step::Heard => false,
            };
            // What is told later may show that it was on by then.
            let was_on = makers.iter().any(|(since, later)| *since < told && *later > told);
            !has_rest && !was_on && self.lockdown_at(told) == Some((false, true))
        };
        let is_blocked_after = |told: Option<usize>| {
            self.ends().any(|(_, at, _, end)| match end {
                End::Told(report) => report.block && self.is_news(report) && Some(at) > told,
                _ => false,
            })
        };
        self.reports_of_none().into_iter().any(|(since, told)| {
            // Nothing is taken of an answer that was on its way while something happened, be it a release.
            let is_overtaken = self.steps.iter().enumerate().any(|(at, step)| {
                let is_event = *step != Step::Silence && makers.iter().any(|(maker, _)| *maker == at);
                Some(at) > since && Some(at) < told && (is_event || self.is_release(at))
            });
            let mut later = makers.iter().filter(|(maker, _)| Some(*maker) > since.max(told));
            !is_overtaken && !is_blocked_after(told) && later.all(|(_, told)| is_kept_over(*told))
        })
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

        // To an account that the bridge has never admitted, nothing is said of a block.
        let is_told_nothing = snap.told.is_none() && snap.cover.is_none() && text == "No access to the bridge";
        let is_open = snap.block() == HostBlock::Open;
        let is_known_open = self.is_known_open();
        if is_open && !is_told_nothing && !self.may_be_open() {
            broken.push("'no block' is shown, and one can have come since or is being made".to_owned());
        }
        if !is_open && is_known_open {
            broken.push(
                "a block is possible, though the bridge told of none and nothing since can have made one".to_owned(),
            );
        }
        // Under Lockdown it is there while a connect or a disconnect is under way.
        let is_under_lockdown =
            shown_lockdown(snap) == Some(true) && matches!(text, "Connecting..." | "Disconnecting...");
        if is_known_open && (tray.offers_unblock)(snap) && !is_under_lockdown {
            broken.push("Unblock Network is offered, and nothing is blocked".to_owned());
        }

        let (shown, known) = (shown_lockdown(snap), self.lockdown_at(self.steps.len()));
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

        let last = self.ends().last();
        // A Status that is newer than every event is shown as it is.
        if let Some((i, at, ReqKind::Status, End::Told(report))) = last {
            let others = |step: &Step| matches!(step, Step::Sent(_) | Step::Ended(_) | Step::Silence);
            let is_newest = match self.steps.iter().rposition(|s| others(s) && *s != Step::Ended(i)) {
                Some(before) if self.steps[before] == Step::Silence => {
                    at > before && !self.steps[self.sent(i) + 1..before].iter().any(others)
                }
                before => before == Some(self.sent(i)),
            };
            let shown = (shown_lockdown(snap), snap.cover);
            if is_newest && self.is_news(report) && shown != (Some(report.lockdown), Some(standing(report.cover()))) {
                broken.push("a newer Status does not win".to_owned());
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
            let is_over =
                connections.is_empty() || self.connection_at(self.steps.len()).0 == Some(ConnectionState::Stopped);
            if is_over && is_offered && !is_for_a_block && snap.own.is_none() && !is_ending(snap) {
                broken.push(format!("{place} offers a Disconnect of nothing, at {text:?}"));
            }
        }
        broken
    }
}

fn is_connect_or_disconnect(kind: ReqKind) -> bool {
    matches!(kind, ReqKind::Start | ReqKind::Stop)
}

/// The Lockdown setting that the menu shows.
fn shown_lockdown(snap: &ProxySnapshot) -> Option<bool> {
    snap.lockdown.shown()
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
