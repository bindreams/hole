//! The one owner of a measurement that the operating system may never answer.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;
use tracing::dispatcher::{self, Dispatch};

use crate::told_once::ToldOnce;

/// What a measurement finds.
pub(crate) trait Finding: Clone + PartialEq + Send + Sync + 'static {
    /// What is measured, for the log.
    const SUBJECT: &'static str;
    /// The name of the thread that measures.
    const THREAD: &'static str;

    /// What is known by a measurement that broke off.
    fn nothing() -> Self;
}

/// One that has ended.
#[derive(Clone)]
pub(crate) struct Measurement<B, F> {
    pub(crate) number: u64,
    pub(crate) beginning: B,
    pub(crate) measured: F,
}

/// What who asked for a measurement goes by.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Answer<F> {
    /// The latest measurement that had ended.
    pub(crate) number: u64,
    /// `None`: the one under way was not waited for.
    pub(crate) measured: Option<F>,
}

/// At most one measurement is under way, and all who ask share it; clones share the owner.
pub(crate) struct Measurements<B, F> {
    turns: watch::Sender<Turns<B, F>>,
    told: ToldOnce,
}

struct Turns<B, F> {
    /// How many have begun: the number of the latest one.
    begun: u64,
    /// When the one under way began.
    under_way: Option<Instant>,
    /// The latest that has ended.
    last: Option<Measurement<B, F>>,
}

impl<B, F> Clone for Measurements<B, F> {
    fn clone(&self) -> Self {
        Self {
            turns: self.turns.clone(),
            told: self.told.clone(),
        }
    }
}

impl<B, F> Default for Measurements<B, F> {
    fn default() -> Self {
        let turns = Turns {
            begun: 0,
            under_way: None,
            last: None,
        };
        Self {
            turns: watch::Sender::new(turns),
            told: ToldOnce::default(),
        }
    }
}

impl<B: Clone + Send + Sync + 'static, F: Finding> Measurements<B, F> {
    /// The latest measurement if it is `good`, else one that began after this call. One that is under way may turn out
    /// good; if not, all who came meanwhile share the next. Who gives up leaves nothing behind but the measurement it may
    /// have begun.
    ///
    /// `measure` has a thread of its own: the end of the runtime would wait for one of the blocking pool. What is logged on
    /// it goes where the caller's log does, but for what the last measurement has said too ([`ToldOnce`]).
    pub(crate) async fn take(
        &self,
        good: impl Fn(&Measurement<B, F>) -> bool,
        begin: impl FnOnce() -> B,
        measure: impl FnOnce() -> F + Send + 'static,
    ) -> Measurement<B, F> {
        let mut turns = self.turns.subscribe();
        let before = turns.borrow().begun;
        let latest = |turns: &Turns<B, F>| turns.last.clone().filter(|last| good(last));
        let free = |turns: &Turns<B, F>| turns.under_way.is_none() || turns.begun > before;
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
        let newer = |turns: &Turns<B, F>| turns.last.clone().filter(|last| last.number > before);
        let ended = turns.wait_for(|turns| newer(turns).is_some()).await;
        let ended = ended.expect("`self` is a sender");
        newer(&ended).expect("it was waited for")
    }

    /// Begins one, unless one is under way, and waits for none. Returns what [`Self::ended_since`] is to be asked: how many
    /// had begun before this call.
    pub(crate) fn begin(&self, beginning: B, measure: impl FnOnce() -> F + Send + 'static) -> u64 {
        let (before, free) = {
            let turns = self.turns.borrow();
            (turns.begun, turns.under_way.is_none())
        };
        if free && self.begin_after(before) {
            self.run(before + 1, beginning, measure);
        }
        before
    }

    /// The latest measurement that has ended, if it began after the first `before`.
    pub(crate) fn ended_since(&self, before: u64) -> Option<Measurement<B, F>> {
        self.turns.borrow().last.clone().filter(|last| last.number > before)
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

    fn run(&self, number: u64, beginning: B, measure: impl FnOnce() -> F + Send + 'static) {
        let without_a_thread = beginning.clone();
        let log = dispatcher::get_default(Dispatch::clone);
        let owner = self.clone();
        let measure_and_end = move || {
            let round = owner.told.round();
            let measured = dispatcher::with_default(round.log(), || {
                catch_unwind(AssertUnwindSafe(measure)).unwrap_or_else(|_| {
                    tracing::error!("{} could not be measured", F::SUBJECT);
                    F::nothing()
                })
            });
            drop(round);
            owner.end(number, beginning, measured);
        };
        let thread = std::thread::Builder::new()
            .name(F::THREAD.into())
            .spawn(move || dispatcher::with_default(&log, measure_and_end));
        if let Err(e) = thread {
            let round = self.told.round();
            dispatcher::with_default(round.log(), || {
                tracing::error!(
                    error = &e as &dyn std::error::Error,
                    "no thread to measure {} on",
                    F::SUBJECT
                );
            });
            drop(round);
            self.end(number, without_a_thread, F::nothing());
        }
    }

    fn end(&self, number: u64, beginning: B, measured: F) {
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

    /// Waits until one has ended since `known` that found something else.
    pub(crate) async fn differs(&self, known: Answer<F>) {
        let mut turns = self.turns.subscribe();
        let other =
            |last: &Measurement<B, F>| last.number > known.number && Some(&last.measured) != known.measured.as_ref();
        drop(turns.wait_for(|turns| turns.last.as_ref().is_some_and(other)).await);
    }

    /// Waits until the one under way has been out for `limit`, and answers without it. Ready at once if it has been.
    pub(crate) async fn overdue(&self, limit: Duration) -> Answer<F> {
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
