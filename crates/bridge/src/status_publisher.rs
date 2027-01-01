//! Publishes the connection and the block of the installed service for every account ([`crate::public_status`]).
//!
//! One task reads both again after each change, and writes what differs from the last line. It takes no lock a command
//! waits for, and nothing waits for it but the end of the service, which waits for a write under way.
//!
//! An answer to a command names the editions that the place may hold from before it ([`StatusPublisher::supersede`]), so a
//! client can tell what was read before its command from what was read after.
//!
//! The publisher is settled once the place holds what it read last, in an edition from after every answer, and the block
//! does not await the system ([`HostReading::block_awaits_the_system`]). Until then it also looks again every
//! [`LOOK_AGAIN`], for as long as the service runs: nothing tells it that the firewall answers now, or that the place can
//! be written. So the edition an answer promised comes as soon as the system lets it. There is one reading at a time:
//! while one hangs, nothing new is published.

use std::io;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use hole_common::edition::Edition;
use tokio::sync::{oneshot, watch};
use tokio::task::{spawn_blocking, JoinHandle};
use tracing::dispatcher::{self, Dispatch};
use tracing::instrument::WithSubscriber as _;
use tun_engine::routing::{CoverPresence, Routing};

use crate::host_reading::{read_host, Host, HostReading};
use crate::public_status::{PublicStatus, Publication, StatusWriter};

/// The pause before the publisher looks again while it is not settled. A paced re-check: each look reads everything
/// anew.
pub(crate) const LOOK_AGAIN: Duration = Duration::from_secs(5);

/// What the publisher and the answers know of the place. Every change of it is one step.
#[derive(Debug, Default)]
struct Bookkeeping {
    /// What the place holds: the line written last, if it was not withdrawn.
    in_place: Option<Publication>,
    /// The edition of the round under way, minted before its reading.
    being_made: Option<Edition>,
    /// An answer needs an edition read after it.
    asked: bool,
    /// `Status` read something else than the line says.
    differs: bool,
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

    /// Tells it of a reading that somebody else took.
    pub(crate) fn told(&self, reading: PublicStatus) {
        self.0.send_if_modified(|books| {
            let differs = !books.says(reading);
            books.differs |= differs;
            differs
        });
    }

    /// Begins a round: what was asked until now is answered by it. Returns its edition, and whether an answer asked for it.
    fn begin(&self) -> (Edition, bool) {
        let edition = Edition::mint();
        let mut asked = false;
        self.0.send_modify(|books| {
            books.being_made = Some(edition.clone());
            books.differs = false;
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

impl Bookkeeping {
    fn says(&self, status: PublicStatus) -> bool {
        self.in_place.as_ref().is_some_and(|line| line.status == status)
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

/// Starts to publish what `host` says with `writer`.
pub(crate) fn start<R: Routing + 'static>(
    publisher: StatusPublisher,
    host: Host<R>,
    writer: StatusWriter,
) -> RunningPublisher {
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(publish_until(stopped, publisher, host, Arc::new(writer)));
    RunningPublisher { stop, task }
}

async fn publish_until<R: Routing + 'static>(
    stopped: oneshot::Receiver<()>,
    publisher: StatusPublisher,
    host: Host<R>,
    writer: Arc<StatusWriter>,
) {
    let mut stopped = pin!(stopped);
    let mut connection = host.connection_changes();
    let mut block = host.block_changes();
    let mut books = publisher.0.subscribe();
    let mut failures = Failures::default();
    let mut unmeasured = None;
    // An answer asked for an edition that is not in the place yet.
    let mut owed = false;
    // Nothing has changed since the last round, whose log says all that this one's would.
    let mut again = false;
    loop {
        // Before the reading, so that a change during it wakes the publisher again.
        connection.mark_unchanged();
        block.mark_unchanged();
        let (edition, asked) = publisher.begin();
        owed |= asked;
        let log = match again {
            true => Dispatch::none(),
            false => dispatcher::get_default(Dispatch::clone),
        };
        let reading = tokio::select! {
            biased;
            _ = &mut stopped => break,
            reading = read_host(&host).with_subscriber(log.clone()) => reading,
        };
        let status = reading.public();
        log_unmeasured(&mut unmeasured, &reading, status);
        let line = books.borrow().in_place.clone();
        let line = match line {
            Some(line) if line.status == status && !owed => Some(line),
            line => {
                let edition = edition.clone();
                put(&writer, line, Publication { status, edition }, log, &mut failures).await
            }
        };
        owed &= line.as_ref().is_none_or(|line| line.edition != edition);
        let says_it = line.as_ref().is_some_and(|line| line.status == status);
        let settled = says_it && !owed && !reading.block_awaits_the_system();
        publisher.end_round(line);

        let wanted = async {
            let wanted = books.wait_for(|books| books.asked || books.differs).await;
            drop(wanted);
        };
        again = tokio::select! {
            biased;
            _ = &mut stopped => break,
            () = wanted => false,
            _ = connection.changed() => false,
            _ = block.changed() => false,
            () = tokio::time::sleep(LOOK_AGAIN), if !settled => true,
        };
    }
    let withdrawn = spawn_blocking(move || writer.withdraw()).await;
    match withdrawn.map_err(io::Error::from).flatten() {
        Ok(()) => publisher.end_round(None),
        Err(e) => tracing::error!(
            error = &e as &dyn std::error::Error,
            "the public status could not be withdrawn"
        ),
    }
}

/// Logs that `reading`, published as `status`, does not know the block, if `logged` is not that already: each reason is
/// logged once until the block is known.
fn log_unmeasured(logged: &mut Option<(CoverPresence, bool)>, reading: &HostReading, status: PublicStatus) {
    let reason = (!status.block.is_measured()).then_some((reading.presence, reading.release_unconfirmed));
    if let Some((presence, release_unconfirmed)) = reason.filter(|_| *logged != reason) {
        tracing::warn!(
            ?presence,
            release_unconfirmed,
            looks_again = reading.block_awaits_the_system(),
            "it is not known whether Hole blocks the network"
        );
    }
    *logged = reason;
}

/// Puts `new` in the place of `old`, and returns what the place holds then. If that fails, `old` is withdrawn: nobody is to
/// go on reading what is no longer so. What the write logs on its own thread goes to `log`; that it failed goes to
/// `failures`.
async fn put(
    writer: &Arc<StatusWriter>,
    old: Option<Publication>,
    new: Publication,
    log: Dispatch,
    failures: &mut Failures,
) -> Option<Publication> {
    let writer = Arc::clone(writer);
    let line = new.clone();
    let write = move || {
        let written = writer.publish(&line);
        let withdrawn = match &written {
            Ok(()) => Ok(()),
            Err(_) => writer.withdraw(),
        };
        (written, withdrawn)
    };
    match spawn_blocking(move || dispatcher::with_default(&log, write)).await {
        Ok((Ok(()), _)) => {
            failures.forget();
            Some(new)
        }
        Ok((Err(e), withdrawn)) => {
            failures.log("the public status could not be written", e);
            match withdrawn {
                Ok(()) => None,
                Err(e) => {
                    failures.log("the last public status could not be withdrawn", e);
                    old
                }
            }
        }
        Err(e) => {
            failures.log("the write of the public status panicked", e.into());
            old
        }
    }
}

/// The failures that were logged since the last write that succeeded: each is logged once, however often a change is tried.
#[derive(Default)]
struct Failures(Vec<(&'static str, io::ErrorKind)>);

impl Failures {
    fn log(&mut self, what: &'static str, error: io::Error) {
        let failure = (what, error.kind());
        if self.0.contains(&failure) {
            return;
        }
        tracing::error!(error = &error as &dyn std::error::Error, "{what}");
        self.0.push(failure);
    }

    fn forget(&mut self) {
        self.0.clear();
    }
}

#[cfg(test)]
#[path = "status_publisher_tests.rs"]
pub(crate) mod status_publisher_tests;
