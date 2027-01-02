//! What the proxy manager alone knows of its connection, readable while a start or a stop holds the manager.

use std::net::IpAddr;
use std::time::Instant;

use hole_common::protocol::{ConnectionState, InvalidFilter, TunnelMode};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tun_engine::routing::failclosed::InstallStamp;
use tun_engine::routing::BlockedIpv6;

use crate::filter::rules::LiveRules;
use crate::traffic::{TrafficMeter, TrafficMetrics};

/// The connection of one proxy manager, which writes it; clones share it.
///
/// It is the only copy of what it holds. A fact that something else can change (the Lockdown setting, whether a cover is
/// still in force) is not stored: its reader asks for it.
#[derive(Clone, Default)]
pub(crate) struct Connection(watch::Sender<Facts>);

/// Outside this module, a sign that something changed, and [`Facts::need`].
#[derive(Default)]
pub(crate) struct Facts {
    under_way: Option<Change>,
    startup_choice_pending: bool,
    /// How many changes have begun, and how many sessions have died.
    begun: u64,
    session: Option<SessionFacts>,
    /// The next try of a connection that should exist, whose last one failed. Stays while that try is under way.
    retry: Option<NextTry>,
    /// Ends the try under way, if new settings end it.
    replaceable_try: Option<CancellationToken>,
    /// The cover that a failed covered start holds.
    held_cover: Option<InstallStamp>,
    /// Why no session runs, if nobody asked for that: the last one ended by itself, or the start that was to make one
    /// broke off. It goes to the user, so it is a fixed sentence.
    death_reason: Option<&'static str>,
    /// What the last operation failed with. It can name a path or a host, so no answer carries it.
    last_error: Option<String>,
    /// How often somebody has asked for the connection to be looked after. It only grows, so no request is taken for the
    /// one before.
    looks_asked: u64,
}

/// When a connection that should exist is tried again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NextTry {
    pub(crate) mode: TunnelMode,
    pub(crate) due: tokio::time::Instant,
}

/// What a connection that nobody is changing wants of the bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Need {
    Nothing,
    /// A session runs.
    Watch(Watched),
    Retry(NextTry),
}

/// A session that runs, as who looks after it sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Watched {
    /// Tells it from the one before.
    pub(crate) started_at: Instant,
    pub(crate) mode: TunnelMode,
    /// From when on the pace lets it be made anew. `None`: at once.
    pub(crate) not_before: Option<tokio::time::Instant>,
}

/// What the manager is doing to the connection. It moves the machine's traffic into the tunnel or out of it, so what a
/// server test finds meanwhile says nothing of the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    Connecting,
    Disconnecting,
}

/// A change, under way until this drops.
#[must_use = "dropped, it ends the change"]
pub(crate) struct ChangeUnderWay(Connection);

/// A startup choice that may still apply, until this drops.
#[must_use = "dropped, the choice is decided"]
pub(crate) struct PendingStartupChoice(Connection);

/// A time with no change under way and no dead session.
pub(crate) struct Quiet {
    facts: watch::Receiver<Facts>,
    /// How many had begun before it.
    begun: u64,
}

/// A session that runs.
pub(crate) struct SessionFacts {
    pub(crate) started_at: Instant,
    /// Where its tunnel leads. `None`: it has no tunnel.
    pub(crate) server: Option<IpAddr>,
    /// [`Watched::not_before`]
    pub(crate) not_before: Option<tokio::time::Instant>,
    pub(crate) restart: Restart,
    pub(crate) udp_proxy_available: bool,
    pub(crate) ipv6_bypass_available: bool,
    /// The block of IPv6 it holds, if any.
    pub(crate) blocked_ipv6: Option<BlockedIpv6>,
    /// The session's own rules. Empty without a tunnel.
    pub(crate) rules: LiveRules,
    pub(crate) traffic: TrafficMeter,
}

/// Whether a session that runs is to be made anew, as it was last found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Restart {
    NotOwed,
    Owed,
    /// Owed, and it could not begin.
    Failed,
}

/// A session's place in a [`Connection`], until this drops.
pub(crate) struct PublishedSession(Connection);

/// A [`NextTry`]'s place in a [`Connection`], until this drops.
pub(crate) struct PublishedRetry(Connection);

/// The place in a [`Connection`] of a try that new settings end, until this drops.
#[must_use = "dropped, new settings no longer end the try"]
pub(crate) struct PublishedTry(Connection);

/// A held cover's place in a [`Connection`], until this drops.
pub(crate) struct PublishedCover(Connection);

/// One moment of a [`Connection`]. All but `state`, `startup_choice_pending` and `death_reason` tell of a session that is
/// [`ConnectionState::Connected`]; without one they are what a stopped bridge answers.
#[derive(Clone)]
pub(crate) struct Report {
    pub(crate) state: ConnectionState,
    pub(crate) startup_choice_pending: bool,
    pub(crate) uptime_secs: u64,
    pub(crate) death_reason: Option<&'static str>,
    pub(crate) invalid_filters: Vec<InvalidFilter>,
    pub(crate) udp_proxy_available: bool,
    pub(crate) ipv6_bypass_available: bool,
}

impl Facts {
    fn state(&self) -> ConnectionState {
        match (self.under_way, &self.session, self.death_reason, self.retry) {
            (Some(Change::Connecting), _, _, None) => ConnectionState::Connecting,
            (Some(Change::Connecting), _, _, Some(_)) => ConnectionState::Reconnecting,
            (Some(Change::Disconnecting), _, _, _) => ConnectionState::Disconnecting,
            (None, Some(session), None, _) => match session.restart {
                Restart::NotOwed => ConnectionState::Connected,
                Restart::Owed => ConnectionState::Reconnecting,
                Restart::Failed => ConnectionState::Reconnecting,
            },
            // It died, and whoever found out ends it next.
            (None, Some(_), Some(_), _) => ConnectionState::Disconnecting,
            (None, None, _, None) => ConnectionState::Stopped,
            (None, None, _, Some(_)) => ConnectionState::Reconnecting,
        }
    }

    pub(crate) fn need(&self) -> Need {
        match (self.under_way, &self.session, self.death_reason, self.retry) {
            (Some(_), _, _, _) => Need::Nothing,
            (None, Some(session), None, _) => Need::Watch(session.watched()),
            (None, Some(_), Some(_), _) => Need::Nothing,
            (None, None, _, Some(next)) => Need::Retry(next),
            (None, None, _, None) => Need::Nothing,
        }
    }

    /// [`Connection::ask_for_a_look`]
    pub(crate) fn looks_asked(&self) -> u64 {
        self.looks_asked
    }

    /// Whether the machine's traffic stays where it is. A dead session leads it nowhere until somebody has ended it.
    fn is_settled(&self) -> bool {
        match self.state() {
            ConnectionState::Connected => true,
            ConnectionState::Stopped => true,
            ConnectionState::Connecting => false,
            ConnectionState::Reconnecting => self.under_way.is_none(),
            ConnectionState::Disconnecting => false,
        }
    }

    fn connected(&self) -> Option<&SessionFacts> {
        self.session
            .as_ref()
            .filter(|_| self.state() == ConnectionState::Connected)
    }
}

impl SessionFacts {
    fn watched(&self) -> Watched {
        Watched {
            started_at: self.started_at,
            mode: match self.server {
                Some(_) => TunnelMode::Full,
                None => TunnelMode::SocksOnly,
            },
            not_before: self.not_before,
        }
    }

    fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }
}

impl Connection {
    /// For the manager, whose lock keeps one change from beginning before another has ended.
    pub(crate) fn begin(&self, change: Change) -> ChangeUnderWay {
        self.0.send_modify(|facts| {
            debug_assert!(facts.under_way.is_none(), "a start or a stop begins inside another");
            facts.begun += 1;
            facts.under_way = Some(change);
        });
        ChangeUnderWay(self.clone())
    }

    /// For the bridge's own start, which decides one choice after another. To leave no gap, it drops this only once a
    /// connect that the choice calls for is under way.
    pub(crate) fn await_startup_choice(&self) -> PendingStartupChoice {
        self.0.send_modify(|facts| {
            debug_assert!(!facts.startup_choice_pending, "one startup choice at a time");
            facts.startup_choice_pending = true;
        });
        PendingStartupChoice(self.clone())
    }

    /// Waits until no change is under way and no dead session is left.
    pub(crate) async fn quiet(&self) -> Quiet {
        let mut facts = self.0.subscribe();
        let begun = {
            let settled = facts.wait_for(Facts::is_settled).await;
            settled.expect("`self` is a sender").begun
        };
        Quiet { facts, begun }
    }

    pub(crate) fn publish_session(&self, session: SessionFacts) -> PublishedSession {
        self.0.send_modify(|facts| {
            debug_assert!(facts.session.is_none(), "one session at a time");
            facts.session = Some(session);
        });
        PublishedSession(self.clone())
    }

    /// The state is [`ConnectionState::Reconnecting`] from here on, unless a session runs or a stop is under way.
    pub(crate) fn publish_retry(&self, next: NextTry) -> PublishedRetry {
        self.0.send_modify(|facts| {
            debug_assert!(facts.retry.is_none(), "one connection to try again at a time");
            facts.retry = Some(next);
        });
        PublishedRetry(self.clone())
    }

    /// For a try of a connection that is made from the settings. Wakes nobody, as [`Self::end_replaceable_try`]: no reader
    /// of the facts asks for it.
    pub(crate) fn publish_replaceable_try(&self, cancel: CancellationToken) -> PublishedTry {
        self.0.send_if_modified(|facts| {
            debug_assert!(facts.replaceable_try.is_none(), "one try at a time");
            facts.replaceable_try = Some(cancel);
            false
        });
        PublishedTry(self.clone())
    }

    /// Ends the try that is made with settings from before. Does nothing between two tries, and nothing to a start that the
    /// person or the computer's start asked for.
    pub(crate) fn end_replaceable_try(&self) {
        let replaceable = self.0.borrow().replaceable_try.clone();
        if let Some(cancel) = replaceable {
            cancel.cancel();
        }
    }

    pub(crate) fn publish_held_cover(&self, cover: InstallStamp) -> PublishedCover {
        self.0.send_modify(|facts| {
            debug_assert!(facts.held_cover.is_none(), "one held cover at a time");
            facts.held_cover = Some(cover);
        });
        PublishedCover(self.clone())
    }

    pub(crate) fn record_error(&self, error: String) {
        self.0.send_modify(|facts| facts.last_error = Some(error));
    }

    /// The session ended by itself. Whoever finds out must end it next: a server test waits for that.
    pub(crate) fn record_death(&self, reason: &'static str) {
        self.0.send_modify(|facts| {
            facts.begun += 1;
            facts.last_error = Some(reason.to_owned());
            facts.death_reason = Some(reason);
        });
    }

    /// A start that no client waits for broke off. A session it had made by then runs on.
    pub(crate) fn record_broken_start(&self, reason: &'static str) {
        self.0.send_modify(|facts| {
            facts.last_error = Some(reason.to_owned());
            if facts.session.is_none() {
                facts.death_reason = Some(reason);
            }
        });
    }

    pub(crate) fn forget_failures(&self) {
        self.0.send_modify(|facts| {
            facts.last_error = None;
            facts.death_reason = None;
        });
    }

    pub(crate) fn forget_death(&self) {
        self.0.send_modify(|facts| facts.death_reason = None);
    }

    /// Has the connection looked after without a wait, whatever its last look found. Call it once all that the look goes by
    /// is published.
    pub(crate) fn ask_for_a_look(&self) {
        self.0.send_modify(|facts| facts.looks_asked += 1);
    }

    /// Wakes after every change, also of what no report tells.
    pub(crate) fn changes(&self) -> watch::Receiver<Facts> {
        self.0.subscribe()
    }

    pub(crate) fn report(&self) -> Report {
        let facts = self.0.borrow();
        let session = facts.connected();
        Report {
            state: facts.state(),
            startup_choice_pending: facts.startup_choice_pending,
            uptime_secs: session.map_or(0, SessionFacts::uptime_secs),
            death_reason: facts.death_reason,
            invalid_filters: session.map(|s| s.rules.current().dropped.clone()).unwrap_or_default(),
            udp_proxy_available: session.is_none_or(|s| s.udp_proxy_available),
            ipv6_bypass_available: session.is_none_or(|s| s.ipv6_bypass_available),
        }
    }

    /// The block of IPv6 in force. A session that died holds its own until someone ends it.
    pub(crate) fn blocked_ipv6(&self) -> Option<BlockedIpv6> {
        self.0.borrow().session.as_ref()?.blocked_ipv6
    }

    /// The server of the tunnel that runs, if one does.
    pub(crate) fn tunnel_server(&self) -> Option<IpAddr> {
        self.0.borrow().session.as_ref()?.server
    }

    /// The traffic of a session that is connected, with its uptime in seconds. Each call is a sample.
    pub(crate) fn sample_traffic(&self) -> Option<(TrafficMetrics, u64)> {
        let facts = self.0.borrow();
        facts.connected().map(|s| (s.traffic.sample(), s.uptime_secs()))
    }

    /// Whether a covered start failed and its cover still blocks the machine. An Unblock takes that cover without the
    /// manager, so this asks the cover's stamp each time.
    pub(crate) fn blocked_until_connected(&self) -> bool {
        self.0.borrow().held_cover.is_some_and(|cover| cover.is_current())
    }

    /// Whether the last operation failed, or the last session ended by itself.
    pub(crate) fn last_failed(&self) -> bool {
        self.0.borrow().last_error.is_some()
    }
}

impl PublishedSession {
    /// The pace lets the session be made anew from `not_before` on.
    pub(crate) fn hold_back(&self, not_before: Option<tokio::time::Instant>) {
        let Self(Connection(facts)) = self;
        facts.send_modify(|facts| {
            let session = facts.session.as_mut().expect("published until `self` drops");
            session.not_before = not_before;
        });
    }

    /// The session is to be made anew, and that could not begin.
    pub(crate) fn restart_failed(&self, error: String) {
        let Self(Connection(facts)) = self;
        facts.send_modify(|facts| {
            let session = facts.session.as_mut().expect("published until `self` drops");
            session.restart = Restart::Failed;
            facts.last_error = Some(error);
        });
    }

    /// The session is to be made anew. If that could not begin before, this does not hide it.
    pub(crate) fn owe_restart(&self) {
        let Self(Connection(facts)) = self;
        facts.send_if_modified(|facts| {
            let session = facts.session.as_mut().expect("published until `self` drops");
            match session.restart {
                Restart::NotOwed => {
                    session.restart = Restart::Owed;
                    true
                }
                Restart::Owed => false,
                Restart::Failed => false,
            }
        });
    }

    /// The session need not be made anew any more, or not now.
    pub(crate) fn forget_restart(&self) {
        let Self(Connection(facts)) = self;
        facts.send_if_modified(|facts| {
            let session = facts.session.as_mut().expect("published until `self` drops");
            match std::mem::replace(&mut session.restart, Restart::NotOwed) {
                Restart::NotOwed => false,
                Restart::Owed => true,
                Restart::Failed => {
                    facts.last_error = None;
                    true
                }
            }
        });
    }
}

impl PublishedRetry {
    pub(crate) fn next(&self) -> NextTry {
        let Self(Connection(facts)) = self;
        facts.borrow().retry.expect("published until `self` drops")
    }

    pub(crate) fn set(&self, next: NextTry) {
        let Self(Connection(facts)) = self;
        facts.send_modify(|facts| facts.retry = Some(next));
    }
}

impl Quiet {
    /// Whether no change has begun and no session has died since.
    pub(crate) fn lasts(&self) -> bool {
        self.facts.borrow().begun == self.begun
    }
}

impl Drop for ChangeUnderWay {
    fn drop(&mut self) {
        let Self(Connection(facts)) = self;
        facts.send_modify(|facts| facts.under_way = None);
    }
}

impl Drop for PendingStartupChoice {
    fn drop(&mut self) {
        let Self(Connection(facts)) = self;
        facts.send_modify(|facts| facts.startup_choice_pending = false);
    }
}

impl Drop for PublishedSession {
    fn drop(&mut self) {
        let Self(Connection(facts)) = self;
        facts.send_modify(|facts| facts.session = None);
    }
}

impl Drop for PublishedRetry {
    fn drop(&mut self) {
        let Self(Connection(facts)) = self;
        facts.send_modify(|facts| facts.retry = None);
    }
}

impl Drop for PublishedTry {
    fn drop(&mut self) {
        let Self(Connection(facts)) = self;
        facts.send_if_modified(|facts| {
            facts.replaceable_try = None;
            false
        });
    }
}

impl Drop for PublishedCover {
    fn drop(&mut self) {
        let Self(Connection(facts)) = self;
        facts.send_modify(|facts| facts.held_cover = None);
    }
}

#[cfg(test)]
#[path = "connection_tests.rs"]
pub(crate) mod connection_tests;
