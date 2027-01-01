//! One reading of the connection and of the block, for `Status` and for the public status.

use std::sync::Arc;

use hole_common::protocol::ConnectionState;
use tun_engine::routing::failclosed::CoverLock;
use tun_engine::routing::{CoverPresence, Routing};

use tokio::sync::{oneshot, watch};
use tracing::dispatcher::{self, Dispatch};

use crate::connection::{Connection, Facts, Report};
use crate::known_lockdown::KnownLockdownCell;
use crate::proxy_manager::effective_intent;
use crate::public_status::{PublicBlock, PublicConnection, PublicStatus};
use crate::unreleased_covers::UnreleasedCovers;

/// What a reading is taken from: handles of the proxy manager's that need no proxy lock.
pub(crate) struct Host<R> {
    pub(crate) connection: Connection,
    pub(crate) routing: Arc<R>,
    pub(crate) known_lockdown: KnownLockdownCell,
    pub(crate) unreleased_covers: UnreleasedCovers,
}

pub(crate) struct HostReading {
    pub(crate) report: Report,
    pub(crate) blocked_until_connected: bool,
    pub(crate) lockdown_enabled: bool,
    pub(crate) standing_cover_expected: bool,
    pub(crate) presence: CoverPresence,
    pub(crate) release_unconfirmed: bool,
}

/// What [`read_host`] measures, which can block.
struct Measured {
    lockdown_enabled: bool,
    standing_cover_expected: bool,
    presence: CoverPresence,
}

impl Measured {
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

impl<R: Routing + 'static> Host<R> {
    /// Wakes with every change of the connection.
    pub(crate) fn connection_changes(&self) -> watch::Receiver<Facts> {
        self.connection.changes()
    }

    /// Wakes when a change of a block may have been made.
    pub(crate) fn block_changes(&self) -> watch::Receiver<u64> {
        CoverLock::changes(self.routing.state_dir())
    }
}

/// The connection is read before the block is measured: read after it, a stop that ends in between would be told as
/// stopped beside the block it has lifted.
///
/// The measurement can block for ever (it forks `pfctl` on macOS and opens the WFP engine on Windows). So it has a thread
/// of its own, which a caller that gives up leaves behind: the end of the runtime would wait for one of the blocking pool.
/// What is logged on that thread goes where the caller's log does.
pub(crate) async fn read_host<R: Routing + 'static>(host: &Host<R>) -> HostReading {
    let report = host.connection.report();
    let blocked_until_connected = host.connection.blocked_until_connected();
    let (routing, known_lockdown) = (Arc::clone(&host.routing), host.known_lockdown.clone());
    let (measured, answer) = oneshot::channel();
    let log = dispatcher::get_default(Dispatch::clone);
    let measure = move || {
        let lockdown = effective_intent(&known_lockdown, routing.state_dir());
        // The one who asked may have given up.
        let _ = measured.send(Measured {
            lockdown_enabled: lockdown.reads_armed(),
            standing_cover_expected: lockdown.installs_standing_cover(),
            presence: routing.lockdown_cover_presence(),
        });
    };
    if let Err(e) = std::thread::Builder::new()
        .name("host-reading".into())
        .spawn(move || dispatcher::with_default(&log, measure))
    {
        tracing::error!(
            error = &e as &dyn std::error::Error,
            "no thread to measure the block on"
        );
    }
    let Measured {
        lockdown_enabled,
        standing_cover_expected,
        presence,
    } = answer.await.unwrap_or_else(|_| {
        tracing::error!("the block could not be measured");
        Measured::nothing()
    });
    HostReading {
        report,
        blocked_until_connected,
        lockdown_enabled,
        standing_cover_expected,
        presence,
        // Read after the measurement, so a release that fails in between is not hidden.
        release_unconfirmed: host.unreleased_covers.any_unmeasured(),
    }
}

impl HostReading {
    pub(crate) fn public(&self) -> PublicStatus {
        PublicStatus {
            connection: public_connection(self.report.state),
            block: self.public_block(),
        }
    }

    /// Whether a later reading may tell the block although nothing in this process changes: it is not known, and the
    /// system did not answer. A change of a cover wakes [`Host::block_changes`].
    pub(crate) fn block_awaits_the_system(&self) -> bool {
        !self.public_block().is_measured() && !self.presence.os_answered()
    }

    /// Only a block that the system confirms is told as one, and only its confirmed absence as none.
    fn public_block(&self) -> PublicBlock {
        if self.blocked_until_connected || self.presence.is_confirmed_live() {
            return PublicBlock::On;
        }
        if self.presence.is_present() || self.release_unconfirmed {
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
