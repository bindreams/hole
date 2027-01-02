//! For work that is done again and again: what its log says each time is told once.

use std::collections::HashSet;
use std::fmt::{self, Write as _};
use std::sync::{Arc, Mutex, PoisonError};

use tracing::dispatcher::{self, Dispatch};
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::subscriber::Interest;
use tracing::{span, Event, Level, Metadata, Subscriber};

/// What the last round of some work logged; clones share it.
///
/// What a round logs for the first time goes to the log as it is. What the round before has logged too, by its whole
/// text, is told at `debug` once the round is over.
#[derive(Clone, Default)]
pub(crate) struct ToldOnce(Arc<Mutex<Texts>>);

#[derive(Default)]
struct Texts {
    last_round: HashSet<String>,
    this_round: HashSet<String>,
    repeats: Vec<String>,
}

/// One round of the work, until this drops. One at a time.
pub(crate) struct Round {
    texts: ToldOnce,
    log: Dispatch,
    /// Where the log goes of who began the round.
    outer: Dispatch,
}

impl ToldOnce {
    pub(crate) fn round(&self) -> Round {
        let outer = dispatcher::get_default(Dispatch::clone);
        let log = Dispatch::new(FirstTimes {
            texts: self.clone(),
            outer: outer.clone(),
            max_level: LevelFilter::current(),
        });
        let texts = self.clone();
        Round { texts, log, outer }
    }

    fn with<T>(&self, f: impl FnOnce(&mut Texts) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Round {
    /// The log for all that is done in the round, on whichever thread.
    pub(crate) fn log(&self) -> &Dispatch {
        &self.log
    }
}

impl Drop for Round {
    fn drop(&mut self) {
        let repeats = self.texts.with(|texts| {
            texts.last_round = std::mem::take(&mut texts.this_round);
            std::mem::take(&mut texts.repeats)
        });
        dispatcher::with_default(&self.outer, || {
            for repeat in repeats {
                tracing::debug!("again: {repeat}");
            }
        });
    }
}

/// Hands everything on to `outer` but the events that are told already.
struct FirstTimes {
    texts: ToldOnce,
    outer: Dispatch,
    max_level: LevelFilter,
}

impl Subscriber for FirstTimes {
    fn event(&self, event: &Event<'_>) {
        if *event.metadata().level() > Level::INFO || self.is_first(text_of(event)) {
            self.outer.event(event);
        }
    }

    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        self.outer.register_callsite(metadata)
    }

    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.outer.enabled(metadata)
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(self.max_level)
    }

    fn new_span(&self, span: &span::Attributes<'_>) -> span::Id {
        self.outer.new_span(span)
    }

    fn record(&self, span: &span::Id, values: &span::Record<'_>) {
        self.outer.record(span, values);
    }

    fn record_follows_from(&self, span: &span::Id, follows: &span::Id) {
        self.outer.record_follows_from(span, follows);
    }

    fn enter(&self, span: &span::Id) {
        self.outer.enter(span);
    }

    fn exit(&self, span: &span::Id) {
        self.outer.exit(span);
    }

    fn clone_span(&self, id: &span::Id) -> span::Id {
        self.outer.clone_span(id)
    }

    fn try_close(&self, id: span::Id) -> bool {
        self.outer.try_close(id)
    }
}

impl FirstTimes {
    fn is_first(&self, text: String) -> bool {
        self.texts.with(|texts| {
            let first = !texts.last_round.contains(&text) && !texts.this_round.contains(&text);
            if !first {
                texts.repeats.push(text.clone());
            }
            texts.this_round.insert(text);
            first
        })
    }
}

/// Everything that `event` says, the causes of its errors included.
fn text_of(event: &Event<'_>) -> String {
    let metadata = event.metadata();
    let mut text = Text(format!("{} {}:", metadata.level(), metadata.target()));
    event.record(&mut text);
    text.0
}

struct Text(String);

impl Visit for Text {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let _ = write!(self.0, " {field}={value:?}");
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        let _ = write!(self.0, " {field}={value}");
        let mut cause = value.source();
        while let Some(error) = cause {
            let _ = write!(self.0, ": {error}");
            cause = error.source();
        }
    }
}

#[cfg(test)]
#[path = "told_once_tests.rs"]
mod told_once_tests;
