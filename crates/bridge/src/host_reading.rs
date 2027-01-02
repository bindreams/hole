//! One reading of the connection and of the block, for `Status` and for the public status.

use std::sync::Arc;
use std::time::Duration;

use hole_common::protocol::ConnectionState;
use tokio::sync::watch;
use tun_engine::routing::failclosed::CoverLock;
use tun_engine::routing::{CoverPresence, Routing};

use crate::connection::{Connection, Facts, Report};
use crate::known_lockdown::KnownLockdownCell;
use crate::measurements::{Answer, Finding, Measurement, Measurements};
use crate::proxy_manager::effective_intent;
use crate::public_status::{PublicBlock, PublicConnection, PublicStatus};
use crate::unreleased_covers::UnreleasedCovers;

/// What a reading is taken from: handles of the proxy manager's that need no proxy lock.
pub(crate) struct Host<R> {
    pub(crate) connection: Connection,
    pub(crate) routing: Arc<R>,
    pub(crate) known_lockdown: KnownLockdownCell,
    pub(crate) unreleased_covers: UnreleasedCovers,
    pub(crate) measurements: BlockMeasurements,
}

/// Measurements of the block. One can hang for ever: it forks `pfctl` on macOS and opens the WFP engine on Windows.
pub(crate) type BlockMeasurements = Measurements<Beginning, Measured>;

/// What one finds of the block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Measured {
    pub(crate) lockdown_enabled: bool,
    pub(crate) standing_cover_expected: bool,
    pub(crate) presence: CoverPresence,
}

impl Finding for Measured {
    const SUBJECT: &'static str = "the block";
    const THREAD: &'static str = "host-reading";

    /// The lean every escape-offering site treats like `live`, never like `absent`: a measurement that did not complete
    /// knows nothing. No cover is vouched for, so a client asks for consent to an update.
    fn nothing() -> Self {
        Self {
            lockdown_enabled: true,
            standing_cover_expected: false,
            presence: CoverPresence::Unreachable,
        }
    }
}

/// What is taken as a measurement begins, before it reads the covers.
#[derive(Clone)]
pub(crate) struct Beginning {
    changes: Changes,
    connection: ConnectionSample,
}

/// The connection at one moment.
#[derive(Clone)]
struct ConnectionSample {
    report: Report,
    blocked_until_connected: bool,
}

/// Every change that Hole makes to the connection or to a cover, from one moment on.
#[derive(Clone)]
struct Changes {
    connection: watch::Receiver<Facts>,
    block: watch::Receiver<u64>,
}

impl Changes {
    fn none_yet(&self) -> bool {
        let unchanged = |changed: Result<bool, _>| changed.is_ok_and(|changed| !changed);
        unchanged(self.connection.has_changed()) && unchanged(self.block.has_changed())
    }
}

/// The connection and the covers of one measurement, or what is known without one.
pub(crate) struct HostReading {
    pub(crate) report: Report,
    pub(crate) blocked_until_connected: bool,
    pub(crate) answer: Answer<Measured>,
    /// What `answer` says.
    pub(crate) measured: Measured,
    pub(crate) release_unconfirmed: bool,
}

impl<R: Routing + 'static> Host<R> {
    /// Wakes with every change of the connection.
    pub(crate) fn connection_changes(&self) -> watch::Receiver<Facts> {
        self.connection.changes()
    }

    /// Wakes when a change of a block may have been made.
    pub(crate) fn block_changes(&self) -> watch::Receiver<u64> {
        CoverLock::changes(self.routing.state_dir())
    }

    /// By a measurement that begins after this call.
    pub(crate) async fn read(&self) -> HostReading {
        self.read_by(|_| false).await
    }

    /// By the latest measurement, if it is numbered after `used` and Hole has changed nothing since it began, else by one
    /// that begins after this call: after a change there is one more, whatever changes during that one. Once one has been
    /// out for `limit`, what is known at this moment without it.
    pub(crate) async fn read_latest(&self, used: u64, limit: Duration) -> HostReading {
        let good =
            |latest: &Measurement<Beginning, Measured>| latest.number > used && latest.beginning.changes.none_yet();
        tokio::select! {
            biased;
            answer = self.measurements.overdue(limit) => self.reading(self.connection_now(), answer),
            reading = self.read_by(good) => reading,
        }
    }

    async fn read_by(&self, good: impl Fn(&Measurement<Beginning, Measured>) -> bool) -> HostReading {
        // The connection is read before the block is measured: read after it, a stop that ends in between would be told as
        // stopped beside the block it has lifted.
        let begin = || Beginning {
            // First, so that a change during the sample counts as one after it.
            changes: Changes {
                connection: self.connection_changes(),
                block: self.block_changes(),
            },
            connection: self.connection_now(),
        };
        let (routing, known_lockdown) = (Arc::clone(&self.routing), self.known_lockdown.clone());
        let measure = move || {
            let lockdown = effective_intent(&known_lockdown, routing.state_dir());
            Measured {
                lockdown_enabled: lockdown.reads_armed(),
                standing_cover_expected: lockdown.installs_standing_cover(),
                presence: routing.lockdown_cover_presence(),
            }
        };
        let Measurement {
            number,
            beginning,
            measured,
        } = self.measurements.take(good, begin, measure).await;
        let measured = Some(measured);
        self.reading(beginning.connection, Answer { number, measured })
    }

    fn connection_now(&self) -> ConnectionSample {
        ConnectionSample {
            report: self.connection.report(),
            blocked_until_connected: self.connection.blocked_until_connected(),
        }
    }

    fn reading(&self, connection: ConnectionSample, answer: Answer<Measured>) -> HostReading {
        let ConnectionSample {
            report,
            blocked_until_connected,
        } = connection;
        HostReading {
            report,
            blocked_until_connected,
            answer,
            measured: answer.measured.unwrap_or_else(Measured::nothing),
            // Read after the measurement, so a release that fails in between is not hidden.
            release_unconfirmed: self.unreleased_covers.any_unmeasured(),
        }
    }
}

impl HostReading {
    pub(crate) fn public(&self) -> PublicStatus {
        PublicStatus {
            connection: public_connection(self.report.state),
            block: self.public_block(),
        }
    }

    /// The number of the latest measurement that it knows of.
    pub(crate) fn number(&self) -> u64 {
        self.answer.number
    }

    /// Whether the measurement under way was not waited for.
    pub(crate) fn is_overdue(&self) -> bool {
        self.answer.measured.is_none()
    }

    /// Whether a later reading may tell the block although nothing in this process changes: it is not known, and the
    /// system did not answer. A change of a cover wakes [`Host::block_changes`].
    pub(crate) fn block_awaits_the_system(&self) -> bool {
        !self.public_block().is_measured() && !self.measured.presence.os_answered()
    }

    /// `On` if the system confirms a block, or a failed covered start's cover still stands by Hole's own stamp. `Off` only
    /// if none is found and no release is unconfirmed.
    fn public_block(&self) -> PublicBlock {
        if self.blocked_until_connected || self.measured.presence.is_confirmed_live() {
            return PublicBlock::On;
        }
        if self.measured.presence.is_present() || self.release_unconfirmed {
            return PublicBlock::Unknown;
        }
        PublicBlock::Off
    }
}

fn public_connection(state: ConnectionState) -> PublicConnection {
    match state {
        ConnectionState::Connected => PublicConnection::Connected,
        ConnectionState::Connecting => PublicConnection::Connecting,
        ConnectionState::Reconnecting => PublicConnection::Connecting,
        ConnectionState::Disconnecting => PublicConnection::Disconnecting,
        ConnectionState::Stopped => PublicConnection::Disconnected,
    }
}

#[cfg(test)]
#[path = "host_reading_tests.rs"]
mod host_reading_tests;
