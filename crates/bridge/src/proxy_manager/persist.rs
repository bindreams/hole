//! The saved target after a start that connected, a person's or a later try of it.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use hole_common::protocol::SessionSource;
use tracing::{debug, error};
use tun_engine::routing::Routing;
use util::versioned_file::StoreError;

use super::ProxyManager;
use crate::dns::system::Dns;
use crate::proxy::Proxy;
use crate::state_placement::SecretStatePlacement;
use crate::target::{self, Target};

/// The connection is up, and the record that it is wanted could not be saved. Logged where it happened.
pub(crate) struct TargetNotRecorded;

impl<P: Proxy, R: Routing, D: Dns> ProxyManager<P, R, D> {
    /// Records that the user wants to be connected, after a start that left a session of `source` running: the one it made,
    /// or the one it found ([`ProxyError::AlreadyRunning`](crate::proxy::ProxyError::AlreadyRunning)). An Unblock can have
    /// recorded `Off` under the session it found.
    ///
    /// The target is written under the cover lock, which the tray's Unblock holds through its release and its own records:
    /// if an Unblock committed since `unblock_snapshot`, its `Off` stands and nothing is written. The caller has had the
    /// proxy since the start, so neither a Disconnect nor a startup choice comes between.
    ///
    /// Runs in `spawn_blocking`, since `target::apply` is sync (the record lock it takes is a leaf lock that must never
    /// cross an `.await`).
    pub(crate) async fn persist_after_start(
        &mut self,
        source: SessionSource,
        unblock_snapshot: u64,
    ) -> Result<(), TargetNotRecorded> {
        if let Some(unfinished) = self.settings.unfinished_update() {
            error!(
                ?unfinished,
                "the target was not persisted after start: an update of the settings is unfinished"
            );
            return Err(TargetNotRecorded);
        }
        let owner = self.routing.owner();
        let generation = Arc::clone(&self.unblock_generation);
        let routing = Arc::clone(&self.routing);
        let outcome = tokio::task::spawn_blocking(move || -> Result<(), StoreError> {
            let lock = routing.lock_covers();
            if generation.load(Ordering::SeqCst) != unblock_snapshot {
                debug!("start's target not written: an unblock committed since its snapshot");
                return Ok(());
            }
            target::apply(lock.state_dir(), &SecretStatePlacement::of_this_process(owner), |_| {
                Target::Connected { source }
            })
            .map(drop)
        })
        .await;

        match outcome {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                error!(
                    error = &e as &dyn std::error::Error,
                    "failed to persist the target after start"
                );
                Err(TargetNotRecorded)
            }
            Err(e) => {
                error!(error = &e as &dyn std::error::Error, "target-persistence task panicked");
                Err(TargetNotRecorded)
            }
        }
    }
}
