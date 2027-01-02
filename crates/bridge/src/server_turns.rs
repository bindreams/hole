//! One test of a server at a time.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::OwnedMutexGuard;

/// The servers that something has or waits for its turn at, by id.
#[derive(Clone, Default)]
pub(crate) struct ServerTurns(Arc<Mutex<HashMap<String, Queue>>>);

#[derive(Default)]
struct Queue {
    /// How many have the turn or wait for it.
    places: usize,
    turn: Arc<tokio::sync::Mutex<()>>,
}

/// The turn at one server, until this drops.
pub(crate) struct ServerTurn {
    // Dropped before the place, so a queue nobody is in is not locked.
    _turn: OwnedMutexGuard<()>,
    place: Place,
}

/// Keeps the server's queue. Dropping the last one removes it.
struct Place {
    turns: ServerTurns,
    server_id: String,
}

impl ServerTurns {
    /// Waits for the turn at the server `server_id`, after all who asked for it before.
    pub(crate) async fn take(&self, server_id: &str) -> ServerTurn {
        let turn = {
            let mut queues = self.queues();
            let queue = queues.entry(server_id.to_owned()).or_default();
            queue.places += 1;
            Arc::clone(&queue.turn)
        };
        let place = Place {
            turns: self.clone(),
            server_id: server_id.to_owned(),
        };
        ServerTurn {
            _turn: turn.lock_owned().await,
            place,
        }
    }

    fn queues(&self) -> MutexGuard<'_, HashMap<String, Queue>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ServerTurn {
    pub(crate) fn server_id(&self) -> &str {
        &self.place.server_id
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut queues = self.turns.queues();
        let Some(queue) = queues.get_mut(&self.server_id) else {
            debug_assert!(false, "a place is in no queue");
            return;
        };
        queue.places -= 1;
        if queue.places == 0 {
            queues.remove(&self.server_id);
        }
    }
}

#[cfg(test)]
#[path = "server_turns_tests.rs"]
mod server_turns_tests;
