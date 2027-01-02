//! Every order of what an account without access hears of the bridge: the refusals of its own requests, what the
//! service publishes for every account, and the answers that an elevated run of Hole brings back. After each the bridge
//! is gone or silent, and then refuses the account again.
//!
//! The rule is the order in which things became so at the bridge. Nothing that was so before an answer that the app has
//! is shown after it, and a whole reading after everything else shows the newest.
//!
//! Once the app knew of a block or had to assume one, Unblock Network is offered until something newer says that there is
//! none. After that it is not offered because of an old line, or of none.

use super::report_orders::{interleaved, Tray};
use super::*;
use hole_bridge::public_status::{PublicBlock, PublicConnection};

const CHECKING: &str = "Checking status...";
const NO_ACCESS: &str = "No access to the bridge";
const LOCKDOWN_UNKNOWN: &str = "Lockdown: Unknown";

/// A published status, or `None` once nothing current is published.
type Line = Option<PublicStatus>;

const LINES: [Line; 4] = [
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
    None,
];

/// What is shown of the connection, and whether Unblock Network is offered.
type Shown = (&'static str, bool);

fn shown_of(line: Line) -> Shown {
    let Some(PublicStatus { connection, block }) = line else {
        return (NO_ACCESS, false);
    };
    let text = match connection {
        PublicConnection::Connected => "Connected",
        PublicConnection::Connecting => "Connecting...",
        PublicConnection::Disconnecting => "Disconnecting...",
        PublicConnection::Disconnected => "Disconnected",
    };
    (text, block != PublicBlock::Off)
}

/// The last thing that the app knew of a block or had to assume.
#[derive(Debug, Clone, Copy, PartialEq)]
enum LastKnown {
    /// Nothing that bears on one, or an answer since that may have brought one.
    Nothing,
    MayBlock,
    NoBlock,
}

impl LastKnown {
    /// Once `read` is read. What is `named` is old, and that nothing is current tells of no block either way.
    fn once_read(self, read: Option<&Publication>, named: &[Publication]) -> Self {
        match read {
            Some(read) if named.contains(read) => self,
            Some(read) if read.status.block == PublicBlock::Off => Self::NoBlock,
            Some(_) => Self::MayBlock,
            None => self,
        }
    }

    /// Once the bridge refuses the account. One that it told of no block before (`is_told`) would not be told of one now.
    fn once_refused(self, is_told: bool) -> Self {
        match self {
            Self::Nothing if is_told => Self::MayBlock,
            Self::Nothing => Self::Nothing,
            Self::MayBlock => Self::MayBlock,
            Self::NoBlock => Self::NoBlock,
        }
    }

    fn once_answered(self, elevated: Elevated) -> Self {
        match self {
            _ if elevated.releases_the_block() => Self::NoBlock,
            Self::Nothing => Self::Nothing,
            Self::MayBlock => Self::MayBlock,
            Self::NoBlock => Self::Nothing,
        }
    }

    /// Whether the menu may show this, if no connect or disconnect is under way.
    fn allows(self, (text, offers_unblock): Shown) -> bool {
        match self {
            Self::Nothing => true,
            Self::MayBlock => offers_unblock,
            Self::NoBlock => text != NO_ACCESS || !offers_unblock,
        }
    }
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
        // Once the answer is there, what may be shown.
        let mut allowed: Option<(Vec<&'static str>, Vec<bool>)> = None;
        // What the answer names.
        let mut named: Vec<Publication> = Vec::new();
        // What is shown for as long as only that is published.
        let mut kept = None;
        let mut last_known = LastKnown::Nothing;
        let mut is_reading_dropped = false;
        let mut is_refused = false;
        let steps = self.steps.iter().chain(&POLL);
        for (at, step) in steps.enumerate() {
            // The app starts a helper only after the bridge has refused the person's own request.
            if *step == Step::Sent && !is_refused {
                let _overtaken = link.record(ReqKind::Status, begin(ReqKind::Status), &refused(), None);
                last_known = last_known.once_refused(self.told.is_some());
                is_refused = true;
            }
            match *step {
                Step::Made => being_made = line(1),
                Step::Published(i) => {
                    place = line(i);
                    being_made = being_made.filter(|_| i != 1);
                    let is_old = place.as_ref().is_some_and(|place| named.contains(place));
                    if let (Some((texts, unblocks)), false) = (&mut allowed, is_old) {
                        let (text, unblock) = shown_of(self.lines[i]);
                        texts.push(text);
                        unblocks.push(unblock);
                    }
                }
                Step::Refused => {
                    unreached = link.record(ReqKind::Status, begin(ReqKind::Status), &refused(), None);
                    is_reading_dropped = false;
                    last_known = last_known.once_refused(self.told.is_some() && !is_refused);
                    is_refused = true;
                }
                Step::Read => read = Some(place.clone()),
                Step::Noted => {
                    let exchange = unreached.take().unwrap().exchange;
                    let read = read.take().unwrap();
                    let is_empty = read.is_none();
                    if !is_reading_dropped {
                        last_known = last_known.once_read(read.as_ref(), &named);
                    }
                    link.finish_refused(exchange, read);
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
                    let (text, unblock) = match (self.elevated, self.elevated.connection()) {
                        (Elevated::Unblocked, _) => (stays, vec![false]),
                        (_, Some(text)) => (vec![text], vec![false, true]),
                        (_, None) => (stays, vec![false, true]),
                    };
                    // Nothing is published from before it, or it tells nothing that a refusal could leave.
                    let mut now = (text, unblock);
                    if place.is_none() || shown().0 == CHECKING {
                        now.0.push(NO_ACCESS);
                        now.1.push(false);
                    }
                    allowed = Some(now);
                    kept = Some(shown());
                    is_reading_dropped = true;
                    last_known = last_known.once_answered(self.elevated);
                }
            }
            // Another account may have turned Lockdown on since an Unblock, and nothing published says no.
            let is_refusal = matches!(step, Step::Refused | Step::Noted);
            let is_published = link.cell().snapshot().bridge.published_block().is_some();
            if let (Some((_, unblocks)), true, false) = (&mut allowed, is_refusal, is_published) {
                unblocks.push(true);
            }
            let now = shown();
            if !last_known.allows(now) {
                return Some(format!(
                    "after step {at} {now:?} is shown, and last known is {last_known:?}"
                ));
            }
            let is_under_way = matches!(now.0, "Connecting..." | "Reconnecting..." | "Disconnecting...");
            if is_under_way && now.1 == self.is_lockdown_known_off(at) {
                return Some(format!("after step {at} {now:?} is shown"));
            }
            // While its Connect is under way, the app shows that.
            if connect.is_some() {
                continue;
            }
            if let Some((texts, unblocks)) = &allowed {
                if !texts.contains(&now.0) || !(is_under_way || unblocks.contains(&now.1)) {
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
            _ => shown_of(place.as_ref().map(|published| published.status)).0,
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

        last_known = LastKnown::MayBlock.once_read(place.as_ref(), &named);

        // The bridge is back. That ends what was shown of it, and the answer before that is no longer there to be kept.
        let back = match is_named {
            true => NO_ACCESS,
            false => shown_of(place.as_ref().map(|published| published.status)).0,
        };
        for poll in ["first", "second"] {
            let refused = link.record(ReqKind::Status, begin(ReqKind::Status), &refused(), None);
            link.finish_refused(refused.unwrap().exchange, place.clone());
            if shown().0 != back {
                return Some(format!(
                    "{:?} is shown at the {poll} refusal after that, not {back:?}",
                    shown()
                ));
            }
            if !last_known.allows(shown()) {
                return Some(format!(
                    "{:?} is shown at the {poll} refusal after that, and last known is {last_known:?}",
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
