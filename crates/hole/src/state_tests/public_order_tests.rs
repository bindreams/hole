//! Every order of what an account without access hears of the bridge: the refusals of its own requests, what the
//! service publishes for every account, and the answers that an elevated run of Hole brings back. After each the bridge
//! is gone or silent, and then refuses the account again.
//!
//! The rule is the order in which things became so at the bridge. Nothing that was so before an answer that the app has
//! is shown after it, and a whole reading after everything else shows the newest.
//!
//! Unblock Network is offered unless what is shown says that nothing blocks: a line that is current, or the answer that an
//! administrator has got. Nothing that was known before it counts.

use super::report_orders::{interleaved, Tray};
use super::*;
use hole_bridge::public_status::{PublicBlock, PublicConnection};

const CHECKING: &str = "Checking status...";
const NO_ACCESS: &str = "No access to the bridge";
const LOCKDOWN_UNKNOWN: &str = "Lockdown: Unknown";

/// A published status, or `None` once nothing current is published.
type Line = Option<PublicStatus>;

const LINES: [Line; 5] = [
    Some(PublicStatus {
        connection: PublicConnection::Connected,
        block: PublicBlock::On,
    }),
    // A connection that is tried again is published so too.
    Some(PublicStatus {
        connection: PublicConnection::Connecting,
        block: PublicBlock::Unknown,
    }),
    Some(PublicStatus {
        connection: PublicConnection::Disconnected,
        block: PublicBlock::Off,
    }),
    // The block comes before the connect ends.
    Some(PublicStatus {
        connection: PublicConnection::Connecting,
        block: PublicBlock::Off,
    }),
    None,
];

fn text_of(line: Line) -> &'static str {
    let Some(PublicStatus { connection, .. }) = line else {
        return NO_ACCESS;
    };
    match connection {
        PublicConnection::Connected => "Connected",
        PublicConnection::Connecting => "Connecting...",
        PublicConnection::Disconnecting => "Disconnecting...",
        PublicConnection::Disconnected => "Disconnected",
    }
}

fn is_under_way(text: &str) -> bool {
    matches!(text, "Connecting..." | "Reconnecting..." | "Disconnecting...")
}

/// What the bridge answers an elevated run, and what that tells of the connection and the block.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Elevated {
    Connected,
    TriedAgain,
    ConnectFailed,
    /// Another Connect is under way.
    ConcurrentConnect,
    Disconnected,
    DisconnectFailed,
    Unblocked,
    UnblockFailed,
}

impl Elevated {
    const EVERY: [Self; 8] = [
        Self::Connected,
        Self::TriedAgain,
        Self::ConnectFailed,
        Self::ConcurrentConnect,
        Self::Disconnected,
        Self::DisconnectFailed,
        Self::Unblocked,
        Self::UnblockFailed,
    ];

    fn connection(self) -> Option<&'static str> {
        match self {
            Self::Connected => Some("Connected"),
            Self::TriedAgain => Some("Reconnecting..."),
            Self::ConnectFailed => Some("Disconnected"),
            Self::ConcurrentConnect => None,
            Self::Disconnected => Some("Disconnected"),
            Self::DisconnectFailed => None,
            Self::Unblocked => None,
            Self::UnblockFailed => None,
        }
    }

    fn is_connect(self) -> bool {
        matches!(
            self,
            Self::Connected | Self::TriedAgain | Self::ConnectFailed | Self::ConcurrentConnect
        )
    }

    /// Whether its answer says that every block is released.
    fn releases_the_block(self) -> bool {
        match self {
            Self::Connected => false,
            Self::TriedAgain => false,
            Self::ConnectFailed => false,
            Self::ConcurrentConnect => false,
            Self::Disconnected => true,
            Self::DisconnectFailed => false,
            Self::Unblocked => true,
            Self::UnblockFailed => false,
        }
    }

    fn start_answer(self) -> Result<BridgeResponse, ClientError> {
        let failed =
            |error: StartError, tried_again| Ok(BridgeResponse::StartFailed(FailedStart { error, tried_again }));
        match self {
            Self::Connected => Ok(BridgeResponse::Ack),
            Self::TriedAgain => failed(StartError::Failed { message: "m".into() }, true),
            Self::ConnectFailed => failed(StartError::Failed { message: "m".into() }, false),
            Self::ConcurrentConnect => Err(ClientError::ConcurrentStart),
            other => unreachable!("{other:?} is no Connect"),
        }
    }

    fn commit_other(self, link: &BridgeLink) {
        let message = || "m".to_owned();
        match self {
            Self::Disconnected => link.stop_answered_to_elevated_run(BridgeResponse::Ack),
            Self::DisconnectFailed => {
                let failed = StopError::Failed { message: message() };
                link.stop_answered_to_elevated_run(BridgeResponse::StopFailed(failed));
            }
            Self::Unblocked => link.unblock_answered_to_elevated_run(BridgeResponse::Ack),
            Self::UnblockFailed => {
                link.unblock_answered_to_elevated_run(BridgeResponse::Error { message: message() });
            }
            connect => unreachable!("{connect:?}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Step {
    /// The service begins to make the second line: it reads the state that it will publish.
    Made,
    /// The service publishes this one of the lines.
    Published(usize),
    /// A request of the app's own is refused.
    Refused,
    /// What is published then is read.
    Read,
    /// The app takes note of it.
    Noted,
    /// The person allows the helper, or has allowed it.
    Sent,
    /// The app has the answer to the helper. It names what is still published from before it, and what is being made.
    Answered,
}

const POLL: [Step; 3] = [Step::Refused, Step::Read, Step::Noted];

/// What becomes of the bridge after the last poll.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Fate {
    Silent,
    Gone(BridgeInstallStatus),
}

const FATES: [Fate; 3] = [
    Fate::Silent,
    Fate::Gone(BridgeInstallStatus::Running),
    Fate::Gone(BridgeInstallStatus::Installed),
];

struct Case<'a> {
    /// The connection that the bridge told of before it refused this account, with Lockdown off.
    told: Option<ConnectionState>,
    lines: [Line; 2],
    elevated: Elevated,
    steps: &'a [Step],
    fate: Fate,
}

impl Case<'_> {
    /// Whether this account knows after the step `at` that Lockdown is off. Once it is refused, it does not.
    fn is_lockdown_known_off(&self, at: usize) -> bool {
        let steps: Vec<_> = self.steps.iter().chain(&POLL).take(at + 1).collect();
        let is_told_off = self.told.is_some();
        let is_off = match self.elevated {
            _ if !steps.contains(&&Step::Answered) => is_told_off,
            Elevated::Unblocked => true,
            Elevated::UnblockFailed => false,
            _ => is_told_off,
        };
        is_off && !steps.contains(&&Step::Refused) && !steps.contains(&&Step::Sent)
    }

    /// The first step after which a rule is broken, and how.
    fn broken(&self, tray: &Tray) -> Option<String> {
        let nowhere = PathBuf::new;
        let link = BridgeLink::with_service_log_dir(
            nowhere(),
            nowhere(),
            noop_hook(),
            stopped_service(),
            nothing_published(),
        );
        if let Some(told) = self.told {
            link.cell()
                .commit_status(told, None, false, standing(CoverPresence::Absent), false);
        }
        // The status line, and whether Unblock Network is offered.
        let shown = || {
            let menu = (tray.menu)(&link.cell().snapshot());
            (menu.status, menu.offers_unblock())
        };
        let begin = |kind| link.begin_under(kind, CutoverDecision::PassThrough);
        let refused = || Err(ClientError::PermissionDenied);

        let line = |i: usize| {
            self.lines[i].map(|status| Publication {
                status,
                edition: format!("e{i}").parse().unwrap(),
            })
        };
        let mut place: Option<Publication> = None;
        let mut being_made: Option<Publication> = None;
        let (mut unreached, mut read, mut sent, mut connect) = (None, None, None, None);
        // Once the answer is there, what may be shown of the connection.
        let mut allowed: Option<Vec<&'static str>> = None;
        // What the answer names.
        let mut named: Vec<Publication> = Vec::new();
        // What is shown for as long as only that is published.
        let mut kept = None;
        // Whether what is shown says that nothing blocks.
        let mut says_no_block = false;
        let mut is_reading_dropped = false;
        let mut is_refused = false;
        let steps = self.steps.iter().chain(&POLL);
        for (at, step) in steps.enumerate() {
            // The app starts a helper only after the bridge has refused the person's own request.
            if *step == Step::Sent && !is_refused {
                let _overtaken = link.record(ReqKind::Status, begin(ReqKind::Status), &refused(), None);
                is_refused = true;
            }
            match *step {
                Step::Made => being_made = line(1),
                Step::Published(i) => {
                    place = line(i);
                    being_made = being_made.filter(|_| i != 1);
                    let is_old = place.as_ref().is_some_and(|place| named.contains(place));
                    if let (Some(texts), false) = (&mut allowed, is_old) {
                        texts.push(text_of(self.lines[i]));
                    }
                }
                Step::Refused => {
                    unreached = link.record(ReqKind::Status, begin(ReqKind::Status), &refused(), None);
                    is_reading_dropped = false;
                    is_refused = true;
                }
                Step::Read => read = Some(place.clone()),
                Step::Noted => {
                    let exchange = unreached.take().unwrap().exchange;
                    let read = read.take().unwrap();
                    let is_empty = read.is_none();
                    let current = read.clone().filter(|read| !named.contains(read));
                    link.finish_refused(exchange, read);
                    if !is_reading_dropped {
                        says_no_block = match current {
                            Some(line) => line.status.block == PublicBlock::Off,
                            // Over an old line the answer may still be shown.
                            None => says_no_block && shown().0 != NO_ACCESS,
                        };
                    }
                    let is_nothing_kept = kept.is_some_and(|(text, _)| text == CHECKING);
                    if (is_empty || is_nothing_kept) && kept.is_some() && shown().0 == NO_ACCESS {
                        kept = Some(shown());
                    }
                }
                Step::Sent if self.elevated.is_connect() => {
                    let mut asked = link.asks().ask(Ask::Connect);
                    asked.let_out().unwrap();
                    let began = link.begin_elevated_run();
                    sent = Some(began);
                    connect = Some((asked, began));
                }
                Step::Sent => sent = Some(link.begin_elevated_run()),
                Step::Answered => {
                    // Beside what its own Connect shows.
                    let before = link.cell().snapshot().bridge;
                    named.extend(place.iter().chain(&being_made).cloned());
                    let editions = named.iter().map(|named| named.edition.clone()).collect();
                    link.supersede(sent.take().unwrap(), editions);
                    match connect.take() {
                        Some((mut asked, began)) => {
                            let answer = self.elevated.start_answer();
                            link.start_answered_to_elevated_run(began, &asked, &answer);
                            asked.came_back(SendEnd::of(&answer));
                            asked.settle();
                        }
                        None => self.elevated.commit_other(&link),
                    }
                    // What is published stays. Otherwise the answer may make doubtful what was known.
                    let stays = match before.published_block() {
                        Some(_) => vec![before.status_text()],
                        None => vec![before.status_text(), CHECKING],
                    };
                    let mut texts = self.elevated.connection().map_or(stays, |text| vec![text]);
                    // Nothing is published from before it, or it tells nothing that a refusal could leave.
                    if place.is_none() || shown().0 == CHECKING {
                        texts.push(NO_ACCESS);
                    }
                    allowed = Some(texts);
                    kept = Some(shown());
                    is_reading_dropped = true;
                    says_no_block = self.elevated.releases_the_block();
                }
            }
            let now = shown();
            let is_offered = match is_refused {
                true => is_under_way(now.0) || !says_no_block,
                false if is_under_way(now.0) => !self.is_lockdown_known_off(at),
                // The bridge has told that nothing blocks, or has not told anything.
                false => self.told.is_none(),
            };
            if now.1 != is_offered {
                return Some(format!("after step {at} {now:?} is shown"));
            }
            // While its Connect is under way, the app shows that.
            if connect.is_some() {
                continue;
            }
            if let Some(texts) = &allowed {
                if !texts.contains(&now.0) {
                    return Some(format!(
                        "after step {at} {now:?} is shown, which is from before the answer"
                    ));
                }
            }
        }
        // The last poll is whole, and nothing came during it.
        let is_named = place.as_ref().is_some_and(|place| named.contains(place));
        let newest = match kept {
            Some(kept) if is_named => kept.0,
            _ => text_of(place.as_ref().map(|published| published.status)),
        };
        if shown().0 != newest {
            return Some(format!("{:?} is shown in the end, not {newest:?}", shown()));
        }

        // Nobody told this account whether Lockdown is on since it was refused, and another one may have turned it on.
        match self.fate {
            Fate::Silent => link.cell().commit_silent(),
            Fate::Gone(service) => {
                let start = begin(ReqKind::Status);
                let gone = link.record(ReqKind::Status, start, &Err(transport_err()), None);
                link.finish_gone(gone.unwrap().exchange, start.decision, ServiceState::Managed(service));
            }
        }
        let menu = (tray.menu)(&link.cell().snapshot());
        if !menu.offers_unblock() || menu.lockdown.0 != LOCKDOWN_UNKNOWN {
            return Some(format!("once it is gone, {menu:?}"));
        }

        // The bridge is back. That ends what was shown of it, and the answer before that is no longer there to be kept.
        let current = place.as_ref().filter(|_| !is_named).map(|published| published.status);
        let is_open = current.is_some_and(|now| now.block == PublicBlock::Off);
        let back = (text_of(current), is_under_way(text_of(current)) || !is_open);
        for poll in ["first", "second"] {
            let refused = link.record(ReqKind::Status, begin(ReqKind::Status), &refused(), None);
            link.finish_refused(refused.unwrap().exchange, place.clone());
            if shown() != back {
                return Some(format!(
                    "{:?} is shown at the {poll} refusal after that, not {back:?}",
                    shown()
                ));
            }
        }
        None
    }
}

/// A reading, two publications and an elevated request, in each order. The service can begin to read the second
/// publication before it answers.
pub(crate) fn a_refused_account(tray: &Tray) {
    let publications = [Step::Published(0), Step::Made, Step::Published(1)];
    let request = [Step::Sent, Step::Answered];
    let mut orders = Vec::new();
    for order in interleaved(&POLL, &publications) {
        orders.extend(interleaved(&order, &request));
    }
    let mut wrong = Vec::new();
    // When it begins matters only before or after the answer.
    orders.retain(|steps| {
        let made = steps.iter().position(|step| *step == Step::Made).unwrap();
        matches!(steps[made + 1], Step::Published(1) | Step::Answered)
    });
    let is_sent_late = |steps: &[Step]| {
        let sent = steps.iter().position(|step| *step == Step::Sent).unwrap();
        let after = steps[sent + 1..].iter().find(|step| **step != Step::Made);
        after == Some(&Step::Answered)
    };
    for told in [None, Some(ConnectionState::Connected)] {
        for first in LINES {
            for (shift, second) in LINES.into_iter().enumerate() {
                for elevated in Elevated::EVERY {
                    // Before its answer, only a Connect shows.
                    let orders = orders
                        .iter()
                        .filter(|steps| elevated.is_connect() || is_sent_late(steps));
                    // With the second lines, each order meets every fate.
                    for (steps, fate) in orders.zip(FATES.into_iter().cycle().skip(shift)) {
                        let case = Case {
                            told,
                            lines: [first, second],
                            elevated,
                            steps,
                            fate,
                        };
                        if let Some(why) = case.broken(tray) {
                            let lines = case.lines;
                            wrong.push(format!(
                                "told {told:?}, {lines:?}, {elevated:?}, {steps:?}, {fate:?}: {why}"
                            ));
                        }
                    }
                }
            }
        }
    }
    let count = wrong.len();
    wrong.truncate(5);
    assert!(
        wrong.is_empty(),
        "{count} orders break the rules, e.g.\n{}",
        wrong.join("\n")
    );
}

/// What the app read or had to assume before says nothing of a block once it no longer holds.
pub(crate) fn what_was_read_before_says_nothing(tray: &Tray) {
    const OPEN: PublicStatus = PublicStatus {
        connection: PublicConnection::Disconnected,
        block: PublicBlock::Off,
    };
    let line = |status| Publication {
        status,
        edition: "e".parse().unwrap(),
    };
    let refuse = |link: &BridgeLink, published: Option<Publication>| {
        let start = link.begin_under(ReqKind::Status, CutoverDecision::PassThrough);
        let refused = link.record(ReqKind::Status, start, &Err(ClientError::PermissionDenied), None);
        link.finish_refused(refused.unwrap().exchange, published);
    };
    type Happens = fn(&BridgeLink);
    // (what happens, what was read before that, what is read after it)
    let table: [(&str, Line, Happens, Line); 7] = [
        (
            "an elevated Unblock has failed, and only the line from before it can be read",
            Some(OPEN),
            |link| {
                link.supersede(link.begin_elevated_run(), vec!["e".parse().unwrap()]);
                link.unblock_answered_to_elevated_run(BridgeResponse::Error { message: "m".into() });
            },
            Some(OPEN),
        ),
        (
            "an elevated Unblock has failed",
            Some(OPEN),
            |link| link.unblock_answered_to_elevated_run(BridgeResponse::Error { message: "m".into() }),
            None,
        ),
        (
            "an update has broken off and the bridge was gone",
            None,
            |link| {
                let gone = Stopped::Unreachable(ServiceState::Managed(BridgeInstallStatus::Installed));
                link.cell().commit_update_failed(UPDATE_FAILED, gone, None, None);
            },
            None,
        ),
        (
            "a connect was published without a block",
            Some(PublicStatus {
                connection: PublicConnection::Connecting,
                ..OPEN
            }),
            |_| {},
            None,
        ),
        (
            "an elevated Connect has brought no answer",
            Some(OPEN),
            |link| {
                let mut asked = link.asks().ask(Ask::Connect);
                asked.let_out().unwrap();
                let _no_answer = link.begin_elevated_run();
            },
            None,
        ),
        (
            "the bridge was gone during an update",
            Some(OPEN),
            |link| {
                let start = link.begin_under(ReqKind::Status, CutoverDecision::Mask);
                let gone = link.record(ReqKind::Status, start, &Err(transport_err()), None);
                assert!(gone.is_none(), "{gone:?}");
            },
            None,
        ),
        (
            "the bridge was gone, and a later exchange sighted it",
            Some(OPEN),
            |link| {
                let start = link.begin_under(ReqKind::Status, CutoverDecision::PassThrough);
                let gone = link.record(ReqKind::Status, start, &Err(transport_err()), None);
                link.supersede(link.begin_elevated_run(), vec!["older".parse().unwrap()]);
                let stopped = ServiceState::Managed(BridgeInstallStatus::Installed);
                link.finish_gone(gone.unwrap().exchange, start.decision, stopped);
            },
            None,
        ),
    ];
    let mut wrong = Vec::new();
    for (case, before, happens, after) in table {
        let link = test_link(test_socket_path("read-before"), noop_hook());
        refuse(&link, before.map(line));
        happens(&link);
        refuse(&link, after.map(line));
        let menu = (tray.menu)(&link.cell().snapshot());
        if !menu.offers_unblock() {
            wrong.push(format!("{case}: {menu:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "Unblock Network is not offered once\n{}",
        wrong.join("\n")
    );
}
