//! One reading of the connection and of the block, for `Status` and for the public status.

use std::sync::Arc;
use std::time::Duration;

use hole_common::protocol::ConnectionState;
use tokio::sync::watch;
use tun_engine::routing::failclosed::CoverLock;
use tun_engine::routing::Routing;

use crate::connection::{Connection, Facts, Report};
use crate::known_lockdown::KnownLockdownCell;
use crate::proxy_manager::effective_intent;
use crate::public_status::{PublicBlock, PublicConnection, PublicStatus};
use crate::unreleased_covers::UnreleasedCovers;

pub(crate) mod measurements;

use measurements::{Answer, Measured, Measurements};

/// What a reading is taken from: handles of the proxy manager's that need no proxy lock.
pub(crate) struct Host<R> {
    pub(crate) connection: Connection,
    pub(crate) routing: Arc<R>,
    pub(crate) known_lockdown: KnownLockdownCell,
    pub(crate) unreleased_covers: UnreleasedCovers,
    pub(crate) measurements: Measurements,
}

pub(crate) struct HostReading {
    pub(crate) report: Report,
    pub(crate) blocked_until_connected: bool,
    pub(crate) answer: Answer,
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

    /// The connection is read before the block is measured: read after it, a stop that ends in between would be told as
    /// stopped beside the block it has lifted.
    pub(crate) async fn read(&self) -> HostReading {
        let connection = self.connection_now();
        let (routing, known_lockdown) = (Arc::clone(&self.routing), self.known_lockdown.clone());
        let measure = move || {
            let lockdown = effective_intent(&known_lockdown, routing.state_dir());
            Measured {
                lockdown_enabled: lockdown.reads_armed(),
                standing_cover_expected: lockdown.installs_standing_cover(),
                presence: routing.lockdown_cover_presence(),
            }
        };
        let answer = self.measurements.take(measure).await;
        self.reading(connection, answer)
    }

    /// As [`Self::read`], but once a measurement has been out for `limit`, what is known without it.
    pub(crate) async fn read_within(&self, limit: Duration) -> HostReading {
        tokio::select! {
            biased;
            reading = self.read() => reading,
            answer = self.measurements.overdue(limit) => self.reading(self.connection_now(), answer),
        }
    }

    fn connection_now(&self) -> (Report, bool) {
        (self.connection.report(), self.connection.blocked_until_connected())
    }

    fn reading(&self, (report, blocked_until_connected): (Report, bool), answer: Answer) -> HostReading {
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
        ConnectionState::Disconnecting => PublicConnection::Disconnecting,
        ConnectionState::Stopped => PublicConnection::Disconnected,
    }
}

#[cfg(test)]
#[path = "host_reading_tests.rs"]
mod host_reading_tests;
