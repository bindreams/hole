//! Word of changed routes and interfaces, as a test announces it.

use std::io;
use std::sync::Arc;

use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tokio::sync::watch;
use tun_engine::net_change::NetWatch;

type Subscriber = UnboundedSender<io::Result<()>>;

/// The test's end of every subscription.
#[derive(Clone, Default)]
pub(crate) struct Announcer(Arc<watch::Sender<Option<Subscriber>>>);

pub(crate) struct StatedNetChanges(UnboundedReceiver<io::Result<()>>);

impl Announcer {
    /// The latest subscription gets the announcements.
    pub(crate) fn subscribe(&self) -> StatedNetChanges {
        let (tx, rx) = unbounded_channel();
        self.0.send_replace(Some(tx));
        StatedNetChanges(rx)
    }

    /// Announces a change, or an error of the subscription, once somebody is subscribed.
    pub(crate) async fn announce(&self, change: io::Result<()>) {
        let mut subscribers = self.0.subscribe();
        let is_open = |tx: &Option<Subscriber>| tx.as_ref().is_some_and(|tx| !tx.is_closed());
        let tx = subscribers.wait_for(is_open).await.expect("`self` is a sender").clone();
        tx.expect("waited for")
            .send(change)
            .expect("somebody was subscribed a moment ago");
    }

    /// Waits until the latest subscription is over, or none was ever made.
    pub(crate) async fn unsubscribed(&self) {
        let latest = self.0.borrow().clone();
        if let Some(latest) = latest {
            latest.closed().await;
        }
    }
}

impl StatedNetChanges {
    /// Nothing ever changes.
    pub(crate) fn none() -> Self {
        Announcer::default().subscribe()
    }
}

impl NetWatch for StatedNetChanges {
    async fn next(&mut self) -> io::Result<()> {
        match self.0.recv().await {
            Some(change) => change,
            None => std::future::pending().await,
        }
    }
}
