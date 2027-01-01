//! Whether a start or a stop of the session is under way, and whether one has begun since. Both move the machine's
//! traffic into the tunnel or out of it, so what a server test finds meanwhile says nothing of the server.

use tokio::sync::watch;

/// The starts and stops of one proxy manager; clones share them.
#[derive(Clone, Default)]
pub(crate) struct SessionChanges(watch::Sender<Changes>);

#[derive(Default)]
struct Changes {
    /// How many have begun.
    begun: u64,
    under_way: bool,
}

/// A start or a stop, under way until this drops.
#[must_use = "dropped, it ends the start or the stop"]
pub(crate) struct SessionChange(SessionChanges);

/// A time with no start or stop under way.
pub(crate) struct Quiet {
    changes: watch::Receiver<Changes>,
    /// How many had begun before it.
    begun: u64,
}

impl SessionChanges {
    /// For the manager, whose lock keeps one start or stop from beginning before another has ended.
    pub(crate) fn begin(&self) -> SessionChange {
        self.0.send_modify(|changes| {
            debug_assert!(!changes.under_way, "a start or a stop begins inside another");
            changes.begun += 1;
            changes.under_way = true;
        });
        SessionChange(self.clone())
    }

    /// Waits until no start or stop is under way.
    pub(crate) async fn quiet(&self) -> Quiet {
        let mut changes = self.0.subscribe();
        let begun = {
            let settled = changes.wait_for(|changes| !changes.under_way).await;
            settled.expect("`self` is a sender").begun
        };
        Quiet { changes, begun }
    }
}

impl Drop for SessionChange {
    fn drop(&mut self) {
        let Self(SessionChanges(changes)) = self;
        changes.send_modify(|changes| changes.under_way = false);
    }
}

impl Quiet {
    /// Whether no start or stop has begun since.
    pub(crate) fn lasts(&self) -> bool {
        self.changes.borrow().begun == self.begun
    }
}

#[cfg(test)]
#[path = "session_changes_tests.rs"]
pub(crate) mod session_changes_tests;
