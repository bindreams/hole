use futures::FutureExt;

use super::*;

#[skuld::test]
async fn one_server_has_one_turn_at_a_time_in_the_order_asked() {
    let turns = ServerTurns::default();
    let first = turns.take("a").await;
    let mut second = Box::pin(turns.take("a"));
    let mut third = Box::pin(turns.take("a"));
    assert!(second.as_mut().now_or_never().is_none());
    assert!(third.as_mut().now_or_never().is_none());

    drop(first);

    assert!(third.as_mut().now_or_never().is_none(), "the second is before it");
    let second = second.as_mut().now_or_never().expect("the turn is free");
    assert!(third.as_mut().now_or_never().is_none());
    drop(second);
    assert!(third.as_mut().now_or_never().is_some());
}

#[skuld::test]
async fn another_server_does_not_wait() {
    let turns = ServerTurns::default();
    let _a = turns.take("a").await;

    assert!(turns.take("b").now_or_never().is_some());
}

/// One that gave up waiting, as the test of a client that went away does, leaves nothing behind.
#[skuld::test]
async fn a_queue_goes_with_the_last_in_it() {
    let turns = ServerTurns::default();
    let first = turns.take("a").await;
    let mut gave_up = Box::pin(turns.take("a"));
    assert!(gave_up.as_mut().now_or_never().is_none());

    drop(gave_up);
    assert_eq!(turns.queues().len(), 1);
    drop(first);
    assert!(turns.queues().is_empty());
}
