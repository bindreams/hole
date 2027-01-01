//! Every order of a Status with an event that can make a report old. What is expected comes from the rules in
//! [`Case::broken_rules`], which know nothing of how the app counts.

use super::*;

/// What a Status tells of the connection, of Lockdown and of a block.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Report {
    connected: bool,
    lockdown: bool,
    block: bool,
}

const REPORTS: [Report; 6] = {
    const fn report(connected: bool, lockdown: bool, block: bool) -> Report {
        Report {
            connected,
            lockdown,
            block,
        }
    }
    [
        report(false, true, true),
        report(false, true, false),
        report(false, false, false),
        report(true, true, true),
        report(true, true, false),
        report(true, false, false),
    ]
};

impl Report {
    fn connection(self) -> ConnectionState {
        match self.connected {
            true => ConnectionState::Connected,
            false => ConnectionState::Stopped,
        }
    }

    fn status_text(self) -> &'static str {
        match self.connected {
            true => "Connected",
            false => "Disconnected",
        }
    }

    fn cover(self) -> CoverPresence {
        match self.block {
            true => CoverPresence::Live,
            false => CoverPresence::Absent,
        }
    }

    fn answer(self) -> Result<BridgeResponse, ClientError> {
        Ok(status_of(self.connection(), self.lockdown, self.cover(), false))
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Event {
    Request(ReqKind, End),
    Silence,
}

/// How a request ends.
#[derive(Debug, Clone, Copy, PartialEq)]
enum End {
    NotYet,
    Done,
    Unusable,
    Broken,
    NotReached,
    Refused,
}

impl End {
    /// The bridge was not there for this account, so it may be another one by now.
    fn is_break(self) -> bool {
        matches!(self, Self::Broken | Self::NotReached | Self::Refused)
    }

    async fn result(self) -> Result<BridgeResponse, ClientError> {
        let outcome = match self {
            Self::NotYet => unreachable!("it has not ended"),
            Self::Done => Outcome::Ack,
            Self::Unusable => Outcome::Undecodable,
            Self::Broken => Outcome::Transport,
            Self::NotReached => Outcome::Connection,
            Self::Refused => Outcome::PermissionDenied,
        };
        outcome.make().await
    }
}

impl Event {
    fn all() -> Vec<Self> {
        use End::*;
        use ReqKind::{LockdownOff, LockdownOn, Other, Start, Status, Stop, Unblock};
        let commands = [Start, Stop, Unblock, LockdownOn, LockdownOff]
            .into_iter()
            .flat_map(|kind| [NotYet, Done, Unusable, Broken, NotReached, Refused].map(|end| Self::Request(kind, end)));
        let questions = [Status, Other]
            .into_iter()
            .flat_map(|kind| [Broken, NotReached, Refused].map(|end| Self::Request(kind, end)));
        commands.chain(questions).chain([Self::Silence]).collect()
    }

    fn steps(self) -> &'static [Step] {
        match self {
            Self::Request(_, End::NotYet) => &[Step::Sent],
            Self::Request(..) => &[Step::Sent, Step::Ended],
            Self::Silence => &[Step::Silence],
        }
    }

    /// The orders of its steps with those of a Status, and without one.
    fn orders(self) -> Vec<Vec<Step>> {
        const STATUS: &[Step] = &[Step::StatusSent, Step::StatusAnswered];
        let own = self.steps();
        let mut orders = match self {
            // They share the connection of the Status, which carries one request at a time.
            Self::Request(ReqKind::Status | ReqKind::Other, _) => vec![[STATUS, own].concat(), [own, STATUS].concat()],
            Self::Request(..) | Self::Silence => interleaved(STATUS, own),
        };
        orders.push(own.to_vec());
        orders
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Step {
    StatusSent,
    StatusAnswered,
    /// The request of the [`Event`].
    Sent,
    Ended,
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

#[derive(Debug)]
struct Case {
    told: Report,
    event: Event,
    steps: Vec<Step>,
    /// What the Status among the steps tells.
    answer: Report,
    update: bool,
    /// Whether the service manager names the state of a bridge that was not reached at once, or after the last step.
    named_at_once: bool,
}

impl Case {
    fn all() -> Vec<Self> {
        let mut cases = Vec::new();
        for event in Event::all() {
            for order in event.orders() {
                let last_of_event = order.iter().rposition(|step| event.steps().contains(step)).unwrap();
                let mut heard_at = vec![None, Some(last_of_event + 1), Some(order.len())];
                heard_at.dedup();
                for heard in heard_at {
                    let mut steps = order.clone();
                    if let Some(at) = heard {
                        steps.insert(at, Step::Heard);
                    }
                    let answers = match steps.contains(&Step::StatusSent) {
                        true => &REPORTS[..],
                        false => &REPORTS[..1],
                    };
                    for told in REPORTS {
                        for &answer in answers {
                            for (update, named_at_once) in [(false, true), (false, false), (true, true)] {
                                cases.push(Self {
                                    told,
                                    event,
                                    steps: steps.clone(),
                                    answer,
                                    update,
                                    named_at_once,
                                });
                            }
                        }
                    }
                }
            }
        }
        cases
    }

    async fn carry_out(&self) -> ProxySnapshot {
        let link = test_link(test_socket_path("report-order"), noop_hook());
        let begin = |kind| {
            let decision = match self.update {
                true => CutoverDecision::Mask,
                false => CutoverDecision::PassThrough,
            };
            link.begin_under(kind, decision)
        };
        link.cell().commit_status(
            self.told.connection(),
            None,
            self.told.lockdown,
            standing(self.told.cover()),
            false,
        );
        let (mut status, mut request, mut unnamed) = (None, None, None);
        for step in &self.steps {
            match (step, self.event) {
                (Step::StatusSent, _) => status = Some(begin(ReqKind::Status)),
                (Step::StatusAnswered, _) => {
                    let unreached = link.record(ReqKind::Status, status.unwrap(), &self.answer.answer(), None);
                    assert!(unreached.is_none());
                }
                (Step::Sent, Event::Request(kind, _)) => request = Some(begin(kind)),
                (Step::Ended, Event::Request(kind, end)) => {
                    match link.record(kind, request.unwrap(), &end.result().await, None) {
                        Some(unreached) if self.named_at_once => link.finish_unreached(unreached).await,
                        unreached => unnamed = unreached,
                    }
                }
                (Step::Silence, _) => link.cell().commit_silent(),
                (Step::Heard, _) => {
                    let start = begin(ReqKind::Other);
                    let metrics = Outcome::Metrics.make().await;
                    assert!(link.record(ReqKind::Other, start, &metrics, None).is_none());
                }
                (Step::Sent | Step::Ended, Event::Silence) => unreachable!("a silence is no request"),
            }
        }
        if let Some(unreached) = unnamed {
            link.finish_unreached(unreached).await;
        }
        link.cell().snapshot()
    }

    fn at(&self, step: Step) -> Option<usize> {
        self.steps.iter().position(|s| *s == step)
    }

    /// The rules that what is shown at the end breaks.
    fn broken_rules(&self, snap: &ProxySnapshot) -> Vec<&'static str> {
        let (kind, end) = match self.event {
            Event::Request(kind, end) => (Some(kind), end),
            Event::Silence => (None, End::NotYet),
        };
        let (sent, ended, silence) = (self.at(Step::Sent), self.at(Step::Ended), self.at(Step::Silence));
        // During an update a Status that tells of no connection is no news.
        let status = self
            .at(Step::StatusSent)
            .zip(self.at(Step::StatusAnswered))
            .filter(|_| self.answer.connected || !self.update);
        // What a silent bridge answers in the end is newer than its silence.
        let is_newer_than = |event: usize| {
            status.is_some_and(|(sent, answered)| sent > event || (silence == Some(event) && answered > event))
        };
        let is_answer = |step: &Step| matches!(step, Step::StatusAnswered | Step::Heard);
        let last_answer = self.steps.iter().rposition(is_answer);
        let text = snap.bridge.status_text();
        let changes_the_connection = matches!(kind, Some(ReqKind::Start | ReqKind::Stop));
        let mut broken = Vec::new();

        // Once the bridge has answered anything after a break, or has left open what became of a Connect or a Disconnect,
        // "Connected" is from a Status that was sent after it.
        if let Some(ended) = ended {
            let is_unclear = changes_the_connection && end == End::Unusable;
            let is_heard_after_break = end.is_break() && last_answer.is_some_and(|answer| answer > ended);
            let is_told = self.answer.connected && is_newer_than(ended);
            if (is_unclear || is_heard_after_break) && text == "Connected" && !is_told {
                broken.push("'Connected' from before a break");
            }
        }

        // Unless Lockdown is known to be off, "no block" is from after everything that can have made one.
        let may_block = matches!(kind, Some(ReqKind::Start | ReqKind::LockdownOn));
        let makers = [
            sent.filter(|_| may_block),
            ended.filter(|_| may_block || end.is_break()),
            silence,
        ];
        let makers: Vec<_> = makers.into_iter().flatten().collect();
        if !makers.is_empty() && snap.lockdown != Some(false) && snap.block() == HostBlock::Open {
            let is_told = !self.answer.block && makers.into_iter().all(is_newer_than);
            if !is_told {
                broken.push("'no block' from before an event that can have made one");
            }
        }

        // A Status that is newer than every event is shown as it is.
        if status.is_some() && [sent, ended, silence].into_iter().flatten().all(is_newer_than) {
            let shown = (text, snap.lockdown, snap.cover);
            let told = (
                self.answer.status_text(),
                Some(self.answer.lockdown),
                Some(standing(self.answer.cover())),
            );
            if shown != told {
                broken.push("a newer Status does not win");
            }
        }

        // What a request did is not taken back by an older Status.
        if end == End::Done && !ended.is_some_and(is_newer_than) {
            let is_open = snap.block() == HostBlock::Open;
            let holds = match kind {
                Some(ReqKind::Start) => text == "Connected",
                Some(ReqKind::Stop) => text == "Disconnected" && is_open,
                Some(ReqKind::Unblock | ReqKind::LockdownOff) => snap.lockdown == Some(false) && is_open,
                Some(ReqKind::LockdownOn) => snap.lockdown == Some(true),
                Some(ReqKind::Status | ReqKind::Other) | None => unreachable!("it does nothing"),
            };
            if !holds {
                broken.push("what a request did is taken back");
            }
        }

        // An event that leaves the connection alone leaves alone what is shown of it.
        if ended.is_none() || !(end.is_break() || changes_the_connection) {
            let told = match status {
                Some(_) => self.answer,
                None => self.told,
            };
            let expected = match silence {
                Some(silence) if last_answer.is_none_or(|answer| answer < silence) => "Bridge not responding",
                _ => told.status_text(),
            };
            if text != expected {
                broken.push("the connection is forgotten without a reason");
            }
        }
        broken
    }
}

#[skuld::test]
async fn no_order_of_a_status_and_an_event_shows_an_old_report_as_current() {
    let cases = Case::all();
    let mut wrong = std::collections::BTreeMap::<String, (usize, String)>::new();
    for case in &cases {
        let snap = case.carry_out().await;
        for rule in case.broken_rules(&snap) {
            let of = format!("{rule}: {:?}, update {}", case.event, case.update);
            let example = || (0, format!("{case:?}\n    shown: {snap:?}"));
            wrong.entry(of).or_insert_with(example).0 += 1;
        }
    }
    let wrong: Vec<_> = wrong
        .iter()
        .map(|(rule, (count, example))| format!("{rule}, {count} times, e.g.\n    {example}"))
        .collect();
    assert!(wrong.is_empty(), "of {} orders:\n{}", cases.len(), wrong.join("\n"));
}

/// The bridge started again between two requests, and the app saw only that the connection it kept had closed.
#[skuld::test]
async fn a_connection_from_before_the_pooled_one_closed_is_not_current() {
    let path = test_socket_path("restarted");
    let _ = std::fs::remove_file(&path);
    let listener = hole_bridge::socket::LocalListener::bind(&path).unwrap();
    let link = test_link(path, noop_hook());
    let serve_first = async { answer_once_and_close(listener.accept().await.unwrap()).await };
    let (first, ()) = tokio::join!(link.send(PlainRequest::Status), serve_first);
    first.unwrap();
    link.cell().commit(ConnectionState::Connected);

    let metrics = || async {
        Json(hole_common::protocol::MetricsResponse {
            bytes_in: 0,
            bytes_out: 0,
            speed_in_bps: 0,
            speed_out_bps: 0,
            uptime_secs: 0,
            filter: None,
        })
    };
    let router = axum::Router::new().route(hole_common::protocol::ROUTE_METRICS, get(metrics));
    let _mock = serve_router_on(listener, router);
    link.send(PlainRequest::Metrics).await.unwrap();

    assert_eq!(
        link.cell().snapshot().bridge,
        BridgeState::Unanswered(NoAnswer::NotYet(ConnectionState::Connected))
    );
}

/// The new bridge answers before the driver of the update dies.
#[skuld::test]
async fn a_connection_lost_in_an_update_that_broke_off_is_told_after_any_answer() {
    let marker_dir = tempfile::tempdir().unwrap();
    marker_in(marker_dir.path());
    let is_dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let dead = Arc::clone(&is_dead);
    let link = BridgeLink::with_service_log_dir_and_liveness(
        test_socket_path("lost-in-update"),
        marker_dir.path().to_path_buf(),
        noop_hook(),
        Arc::new(move |_| match dead.load(Ordering::SeqCst) {
            true => cosca::identity::Liveness::Dead,
            false => cosca::identity::Liveness::Alive,
        }),
        stopped_service(),
    );
    link.cell().commit(ConnectionState::Connected);
    for (kind, outcome) in [
        (ReqKind::Status, Outcome::Transport),
        (ReqKind::Other, Outcome::Metrics),
    ] {
        record_all(&link, None, vec![(kind, outcome.make().await)]).await;
    }
    is_dead.store(true, Ordering::SeqCst);

    let stopped = Ok(status_resp(ConnectionState::Stopped));
    record_all(&link, None, vec![(ReqKind::Status, stopped)]).await;

    assert_eq!(reason(&link.cell().snapshot()), Some(super::super::UPDATE_FAILED));
}

/// An elevated run sends the Start of an account that the bridge refuses, and the app's own Status is refused meanwhile.
#[skuld::test]
async fn the_answer_to_a_connect_is_newer_than_a_refusal_during_it() {
    for (end, text) in [(End::Done, "Connected"), (End::Unusable, "Checking status...")] {
        let link = test_link(test_socket_path("refused-meanwhile"), noop_hook());
        let asked = link.asks().ask(Ask::Connect);
        let start = link.begin_elevated_run();
        record_status(&link, Err(ClientError::PermissionDenied));
        // The account is admitted, and the bridge reads its state before it connects.
        record_status(
            &link,
            Ok(status_of(ConnectionState::Stopped, true, CoverPresence::Absent, false)),
        );

        link.start_answered_to_elevated_run(start, &asked, &end.result().await);

        let snap = link.cell().snapshot();
        assert_eq!(
            (snap.bridge.status_text(), snap.block()),
            (text, HostBlock::Untold),
            "{end:?}"
        );
    }
}
