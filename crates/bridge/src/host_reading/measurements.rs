//! The one owner of the measurement of the block, which can block for ever: it forks `pfctl` on macOS and opens the WFP
//! engine on Windows.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;
use tracing::dispatcher::{self, Dispatch};
use tun_engine::routing::CoverPresence;

use super::{Changes, ConnectionSample};
use crate::told_once::ToldOnce;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Measured {
    pub(crate) lockdown_enabled: bool,
    pub(crate) standing_cover_expected: bool,
    pub(crate) presence: CoverPresence,
}

impl Measured {
    /// The lean every escape-offering site treats like `live`, never like `absent`: a measurement that did not complete
    /// knows nothing. No cover is vouched for, so a client asks for consent to an update.
    pub(super) fn nothing() -> Self {
        Self {
            lockdown_enabled: true,
            standing_cover_expected: false,
            presence: CoverPresence::Unreachable,
        }
    }
}

/// What is taken as a measurement begins, before it reads the covers.
#[derive(Clone)]
pub(super) struct Beginning {
    pub(super) changes: Changes,
    pub(super) connection: ConnectionSample,
}

/// One that has ended.
#[derive(Clone)]
pub(super) struct Measurement {
    pub(super) number: u64,
    pub(super) beginning: Beginning,
    pub(super) measured: Measured,
}

/// What who asked for a measurement goes by.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Answer {
    /// The latest measurement that had ended.
    pub(super) number: u64,
    /// `None`: the one under way was not waited for.
    pub(super) measured: Option<Measured>,
}

/// At most one measurement is under way, and all who ask share it; clones share the owner.
#[derive(Clone, Default)]
pub(crate) struct Measurements {
    turns: watch::Sender<Turns>,
    told: ToldOnce,
}

#[derive(Default)]
struct Turns {
    /// How many have begun: the number of the latest one.
    begun: u64,
    /// When the one under way began.
    under_way: Option<Instant>,
    /// The latest that has ended.
    last: Option<Measurement>,
}

impl Measurements {
    /// The latest measurement if it is `good`, else one that began after this call. One that is under way may turn out
    /// good; if not, all who came meanwhile share the next. Who gives up leaves nothing behind but the measurement it may
    /// have begun.
    ///
    /// `measure` has a thread of its own: the end of the runtime would wait for one of the blocking pool. What is logged on
    /// it goes where the caller's log does, but for what the last measurement has said too ([`ToldOnce`]).
    pub(super) async fn take(
        &self,
        good: impl Fn(&Measurement) -> bool,
        begin: impl FnOnce() -> Beginning,
        measure: impl FnOnce() -> Measured + Send + 'static,
    ) -> Measurement {
        let mut turns = self.turns.subscribe();
        let before = turns.borrow().begun;
        let latest = |turns: &Turns| turns.last.clone().filter(|last| good(last));
        let free = |turns: &Turns| turns.under_way.is_none() || turns.begun > before;
        {
            let ready = turns.wait_for(|turns| latest(turns).is_some() || free(turns)).await;
            let ready = ready.expect("`self` is a sender");
            if let Some(latest) = latest(&ready) {
                return latest;
            }
        }
        // Another who waited may have begun it.
        if self.begin_after(before) {
            self.run(before + 1, begin(), measure);
        }
        let newer = |turns: &Turns| turns.last.clone().filter(|last| last.number > before);
        let ended = turns.wait_for(|turns| newer(turns).is_some()).await;
        let ended = ended.expect("`self` is a sender");
        newer(&ended).expect("it was waited for")
    }

    fn begin_after(&self, before: u64) -> bool {
        self.turns.send_if_modified(|turns| {
            let next = turns.begun == before;
            if next {
                debug_assert!(turns.under_way.is_none(), "one measurement at a time");
                turns.begun += 1;
                turns.under_way = Some(Instant::now());
            }
            next
        })
    }

    fn run(&self, number: u64, beginning: Beginning, measure: impl FnOnce() -> Measured + Send + 'static) {
        let without_a_thread = beginning.clone();
        let log = dispatcher::get_default(Dispatch::clone);
        let owner = self.clone();
        let measure_and_end = move || {
            let round = owner.told.round();
            let measured = dispatcher::with_default(round.log(), || {
                catch_unwind(AssertUnwindSafe(measure)).unwrap_or_else(|_| {
                    tracing::error!("the block could not be measured");
                    Measured::nothing()
                })
            });
            drop(round);
            owner.end(number, beginning, measured);
        };
        let thread = std::thread::Builder::new()
            .name("host-reading".into())
            .spawn(move || dispatcher::with_default(&log, measure_and_end));
        if let Err(e) = thread {
            let round = self.told.round();
            dispatcher::with_default(round.log(), || {
                tracing::error!(
                    error = &e as &dyn std::error::Error,
                    "no thread to measure the block on"
                );
            });
            drop(round);
            self.end(number, without_a_thread, Measured::nothing());
        }
    }

    fn end(&self, number: u64, beginning: Beginning, measured: Measured) {
        let ended = Measurement {
            number,
            beginning,
            measured,
        };
        self.turns.send_modify(|turns| {
            turns.under_way = None;
            turns.last = Some(ended);
        });
    }

    /// Waits until one has ended since `known` that says something else of the block.
    pub(crate) async fn differs(&self, known: Answer) {
        let mut turns = self.turns.subscribe();
        let other = |last: &Measurement| last.number > known.number && Some(last.measured) != known.measured;
        drop(turns.wait_for(|turns| turns.last.as_ref().is_some_and(other)).await);
    }

    /// Waits until the one under way has been out for `limit`, and answers without it. Ready at once if it has been.
    pub(crate) async fn overdue(&self, limit: Duration) -> Answer {
        let mut turns = self.turns.subscribe();
        loop {
            let (begun, began) = {
                let turns = turns.borrow_and_update();
                (turns.begun, turns.under_way)
            };
            let out = async {
                match began {
                    Some(began) if began.elapsed() >= limit => {}
                    Some(began) => tokio::time::sleep_until(began + limit).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                _ = turns.changed() => {}
                () = out => return Answer { number: begun - 1, measured: None },
            }
        }
    }
}

#[cfg(test)]
#[path = "measurements_tests.rs"]
pub(crate) mod measurements_tests;
