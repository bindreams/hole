//! Publishes the connection and the block of the installed service for every account ([`crate::public_status`]).
//!
//! One task reads both again after each change, and writes what differs from the last line. It measures the block only if
//! Hole has changed something since the last measurement began, or that one had no answer. It takes no lock a command waits
//! for, and nothing waits for it but the end of the service, which waits for a write under way.
//!
//! An answer to a command names the editions that the place may hold from before it ([`StatusPublisher::supersede`]), so a
//! client can tell what was read before its command from what was read after.
//!
//! The publisher is settled once the place holds what it read last, in an edition from after every answer, and the block
//! does not await the system ([`HostReading::block_awaits_the_system`]). Until then it also looks again every
//! [`LOOK_AGAIN`], for as long as the service runs: nothing tells it that the firewall answers now, or that the place can
//! be written. So the edition an answer promised comes as soon as the system lets it. Its line may come from a measurement
//! from before the answer, but not from before a change that the answer followed.
//!
//! Once a measurement of the block has been out for [`OVERDUE`], the line is written without it, and after each change
//! again: the connection as it is, and the block as unknown unless Hole itself knows of one. The answer replaces it, however
//! late it comes; if something has changed since the question, the answer to one more question does.
//!
//! Limit: nothing tells the publisher that a session has ended by itself. Until a client's `Status` or `Metrics` finds out,
//! the line goes on saying `connected`.

use std::io;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use hole_common::edition::Edition;
use tokio::sync::{oneshot, watch};
use tokio::task::{spawn_blocking, JoinHandle};
use tracing::dispatcher::{self, Dispatch};
use tracing::instrument::WithSubscriber as _;
use tun_engine::routing::Routing;

use crate::host_reading::{Host, HostReading};
use crate::public_status::{PublicStatus, Publication};
use crate::told_once::ToldOnce;

/// The pause before the publisher looks again while it is not settled.
pub(crate) const LOOK_AGAIN: Duration = Duration::from_secs(5);

/// How long a measurement of the block may be out before the line is written without it.
pub(crate) const OVERDUE: Duration = Duration::from_secs(10);

/// The place of the line, as the publisher changes it. [`StatusWriter`](crate::public_status::StatusWriter) is the real one.
pub(crate) trait LinePlace: Send + Sync + 'static {
    /// Puts `publication`, as this process's, in the place of the last one. A reader finds the one or the other, whole.
    fn publish(&self, publication: &Publication) -> io::Result<()>;

    /// Takes the line away. That there is none is success.
    fn withdraw(&self) -> io::Result<()>;
}

/// What the publisher and the answers know of the place. Every change of it is one step.
#[derive(Debug, Default)]
struct Bookkeeping {
    /// What the place holds: the line written last, if it was not withdrawn.
    in_place: Option<Publication>,
    /// The edition of the round under way, minted before its reading.
    being_made: Option<Edition>,
    /// An answer needs an edition read after it.
    asked: bool,
}

/// The publisher, as the handlers know it; clones share it.
#[derive(Clone, Default)]
pub(crate) struct StatusPublisher(watch::Sender<Bookkeeping>);

impl StatusPublisher {
    /// The editions that a reader may still find and whose reading may have begun before now, and asks for a new one. Never
    /// waits.
    pub(crate) fn supersede(&self) -> Vec<Edition> {
        let mut editions = Vec::new();
        self.0.send_modify(|books| {
            let in_place = books.in_place.as_ref().map(|line| &line.edition);
            editions.extend(in_place.into_iter().chain(&books.being_made).cloned());
            books.asked = true;
        });
        editions
    }

    /// Begins a round: what was asked until now is answered by it. Returns its edition, and whether an answer asked for it.
    fn begin(&self) -> (Edition, bool) {
        let edition = Edition::mint();
        let mut asked = false;
        self.0.send_modify(|books| {
            books.being_made = Some(edition.clone());
            asked = std::mem::take(&mut books.asked);
        });
        (edition, asked)
    }

    /// Ends the round under way, which left `line` in the place.
    fn end_round(&self, line: Option<Publication>) {
        self.0.send_modify(|books| {
            books.being_made = None;
            books.in_place = line;
        });
    }
}

/// A publisher that runs. Dropped, it ends too, and nobody waits for that.
pub(crate) struct RunningPublisher {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl RunningPublisher {
    /// Withdraws the line. Gives up a reading under way, and waits for a write under way.
    pub(crate) async fn end(self) {
        drop(self.stop);
        if let Err(e) = self.task.await {
            tracing::error!(error = &e as &dyn std::error::Error, "the status publisher panicked");
        }
    }
}

/// [`RunningPublisher::end`] of the service's, if it has one.
pub(crate) async fn end(running: Option<RunningPublisher>) {
    if let Some(running) = running {
        running.end().await;
    }
}

/// Starts to publish in `place` what `host` says.
pub(crate) fn start<R: Routing + 'static>(
    publisher: StatusPublisher,
    host: Host<R>,
    place: impl LinePlace,
) -> RunningPublisher {
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(publish_until(stopped, publisher, host, Arc::new(place)));
    RunningPublisher { stop, task }
}

async fn publish_until<R: Routing + 'static>(
    stopped: oneshot::Receiver<()>,
    publisher: StatusPublisher,
    host: Host<R>,
    place: Arc<impl LinePlace>,
) {
    let mut stopped = pin!(stopped);
    let mut connection = host.connection_changes();
    let mut block = host.block_changes();
    let mut books = publisher.0.subscribe();
    let told = ToldOnce::default();
    // An answer asked for an edition that is not in the place yet.
    let mut owed = false;
    // The number of the last measurement that is not to be read again: the system had no answer.
    let mut used = 0;
    loop {
        // Before the reading, so that a change during it wakes the publisher again.
        connection.mark_unchanged();
        block.mark_unchanged();
        let (edition, asked) = publisher.begin();
        owed |= asked;
        let reading = tokio::select! {
            biased;
            _ = &mut stopped => break,
            reading = host.read_latest(used, OVERDUE) => reading,
        };
        let status = reading.public();
        let old = books.borrow().in_place.clone();
        let round = told.round();
        let write = async {
            log_unknown(&reading, status);
            match old {
                Some(old) if old.status == status && !owed => Some(old),
                old => {
                    let edition = edition.clone();
                    put(&place, old, Publication { status, edition }).await
                }
            }
        };
        let line = write.with_subscriber(round.log().clone()).await;
        drop(round);
        owed &= line.as_ref().is_none_or(|line| line.edition != edition);
        let says_it = line.as_ref().is_some_and(|line| line.status == status);
        let settled = says_it && !owed && !reading.block_awaits_the_system();
        publisher.end_round(line);

        let wanted = async {
            drop(books.wait_for(|books| books.asked).await);
        };
        let measurements = &host.measurements;
        tokio::select! {
            biased;
            _ = &mut stopped => break,
            () = wanted => {}
            _ = connection.changed() => {}
            _ = block.changed() => {}
            // One that somebody else asked for, or the one that was not waited for.
            () = measurements.differs(reading.answer) => {}
            _ = measurements.overdue(OVERDUE), if !reading.is_overdue() => {}
            () = tokio::time::sleep(LOOK_AGAIN), if !settled => {
                if reading.block_awaits_the_system() {
                    used = reading.number();
                }
            }
        }
    }
    let last = books.borrow().in_place.clone();
    publisher.end_round(withdraw(&place, last).await);
}

/// Logs why `status`, which `reading` says, does not tell the block. What failed has logged its cause itself.
fn log_unknown(reading: &HostReading, status: PublicStatus) {
    if reading.is_overdue() {
        tracing::warn!(
            seconds = OVERDUE.as_secs(),
            "the system has not answered whether Hole blocks the network; the public status is told without the answer"
        );
    } else if !status.block.is_measured() {
        tracing::info!(
            presence = ?reading.measured.presence,
            release_unconfirmed = reading.release_unconfirmed,
            looks_again = reading.block_awaits_the_system(),
            "it is not known whether Hole blocks the network"
        );
    }
}

/// Puts `new` in the place of `old`, and returns what the place holds then. If that fails, `old` is withdrawn: nobody is to
/// go on reading what is no longer so.
async fn put(place: &Arc<impl LinePlace>, old: Option<Publication>, new: Publication) -> Option<Publication> {
    let line = new.clone();
    match on_a_blocking_thread(place, move |place| place.publish(&line)).await {
        Ok(()) => Some(new),
        Err(e) => {
            tracing::error!(
                error = &e as &dyn std::error::Error,
                "the public status could not be written"
            );
            withdraw(place, old).await
        }
    }
}

/// Takes `line` out of the place, and returns what the place holds then.
async fn withdraw(place: &Arc<impl LinePlace>, line: Option<Publication>) -> Option<Publication> {
    match on_a_blocking_thread(place, |place| place.withdraw()).await {
        Ok(()) => None,
        Err(e) => {
            tracing::error!(
                error = &e as &dyn std::error::Error,
                "the public status could not be withdrawn"
            );
            line
        }
    }
}

/// A panic is a failure too. What `change` logs goes where the caller's log does.
async fn on_a_blocking_thread<P: LinePlace>(
    place: &Arc<P>,
    change: impl FnOnce(&P) -> io::Result<()> + Send + 'static,
) -> io::Result<()> {
    let place = Arc::clone(place);
    let log = dispatcher::get_default(Dispatch::clone);
    let changed = spawn_blocking(move || dispatcher::with_default(&log, || change(&place))).await;
    changed.map_err(io::Error::from).flatten()
}

#[cfg(test)]
#[path = "status_publisher_tests.rs"]
pub(crate) mod status_publisher_tests;
