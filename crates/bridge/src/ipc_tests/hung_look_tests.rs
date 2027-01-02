//! The computer does not answer what its default routes are, and a connection is to be tried again meanwhile.

use std::time::Duration;

use super::boot_connect_tests::{one_thread, Booted};
use super::reconnect_tests::{reconnecting, set_network, Tries};
use super::*;
use crate::connection::Need;
use crate::coverage::Coverage;
use crate::proxy_manager::proxy_manager_tests::test_config;
use crate::started_by::StartedBy;
use crate::test_support::frozen_clock::FrozenClock;
use crate::test_support::upstream::{hold_next_read, over_ipv4, HeldRead, ReadOn};

/// A bridge that waits for its second try and looks at the network, which has changed since the first.
struct Looking {
    booted: Booted,
    tries: Tries,
    clock: FrozenClock,
    read: HeldRead,
    reads_on: ReadOn,
}

async fn looking(name: &str) -> Looking {
    let (booted, tries, clock) = reconnecting(name).await;
    // Before the first try, in it, and after it.
    booted.reads(3).await;
    set_network(&booted, over_ipv4(8));
    let (read, reading) = hold_next_read(&booted.routing);
    booted.routing.net_changes.announce(Ok(())).await;
    let reads_on = reading.await.unwrap();
    Looking {
        booted,
        tries,
        clock,
        read,
        reads_on,
    }
}

impl Booted {
    /// Asserted before anything waits for the proxy: it would do so for ever.
    fn assert_the_proxy_is_free(&self) {
        assert!(self.manager.try_lock().is_ok(), "the look has the proxy");
    }
}

#[skuld::test]
fn a_disconnect_does_not_wait_for_a_look_at_the_network() {
    one_thread().block_on(async {
        let Looking {
            booted,
            tries,
            clock,
            read,
            ..
        } = looking("look-disconnect").await;
        booted.assert_the_proxy_is_free();
        let mut client = TestClient::without_socket(booted.router.clone()).await;
        assert_eq!(get_status(&mut client).await.state, ConnectionState::Reconnecting);

        assert_eq!(consume(post_stop(&mut client).await).await, 200);

        assert_eq!(get_status(&mut client).await.state, ConnectionState::Stopped);
        // Its answer is that of another network, which nobody asks about any more.
        drop(read);
        clock.advance(Duration::from_secs(3600)).await;
        assert_eq!(consume(post_start(&mut client, &test_config(), "A").await).await, 500);
        assert_eq!(tries.count(), 2, "the person's own Connect alone");
        assert_eq!((booted.need(), booted.target()), (Need::Nothing, Target::Off));
        booted.stop_from(clock).await;
    });
}

#[skuld::test]
fn the_stop_of_the_bridge_does_not_wait_for_a_look_at_the_network() {
    one_thread().block_on(async {
        let Looking {
            booted, clock, read, ..
        } = looking("look-stop").await;
        booted.assert_the_proxy_is_free();
        booted.stop_from(clock).await;
        drop(read);
    });
}

/// The end of the process is that of its runtime, which waits for what runs on a thread of it.
#[skuld::test]
fn the_end_of_the_process_does_not_wait_for_a_look_at_the_network() {
    let runtime = one_thread();
    let read = runtime.block_on(async {
        let Looking {
            booted,
            clock,
            read,
            reads_on,
            ..
        } = looking("look-end").await;
        assert_eq!(reads_on, ReadOn::OwnThread);
        booted.stop_from(clock).await;
        read
    });
    drop(runtime);
    drop(read);
}

#[skuld::test]
fn the_tries_go_on_while_one_look_at_the_network_hangs() {
    one_thread().block_on(async {
        let Looking {
            booted,
            tries,
            clock,
            read,
            ..
        } = looking("look-hangs").await;
        booted.assert_the_proxy_is_free();
        let reads = *booted.routing.upstream_reads.borrow();

        for count in 2..5 {
            // Longer than each of these waits, and than a look waits for its answer.
            clock.advance(Duration::from_secs(30)).await;
            booted.failed(&tries, count).await;
        }

        // Each try reads what it is made over by itself.
        let reads = reads + 3;
        assert_eq!(
            *booted.routing.upstream_reads.borrow(),
            reads,
            "more than one look hangs"
        );
        let network = booted.manager.lock().await.network_reader_handle();
        drop(read);
        network.ended().await;
        booted.routing.net_changes.announce(Ok(())).await;
        booted.reads(reads + 1).await;
        booted.stop_from(clock).await;
    });
}

/// What a look found is of no use once the connection is another one.
#[skuld::test]
fn a_change_throws_away_the_look_that_it_overtook() {
    one_thread().block_on(async {
        let Looking {
            booted,
            tries,
            clock,
            read,
            ..
        } = looking("look-overtaken").await;
        let mut manager = booted.manager.try_lock().expect("the look has the proxy");
        let network = manager.network_reader_handle();
        drop(read);
        // The look has its answer, and waits for the proxy.
        while network.is_waited_for() {
            tokio::task::yield_now().await;
        }
        set_network(&booted, over_ipv4(9));
        manager.disconnect_and_open(|_| {}).await.unwrap();
        let (connecting, cancel) = (manager.begin_connecting(), booted.lifecycle.admit_start().unwrap());
        let source = explicit(&test_config());
        let another = manager.start_begun(connecting, &source, Coverage::Uncovered, StartedBy::Boot, cancel);
        another.await.unwrap_err();
        let reads = *booted.routing.upstream_reads.borrow();
        drop(manager);

        // The look that is made instead comes after the overtaken one.
        tokio::select! {
            () = booted.reads(reads + 1) => {}
            () = booted.failed(&tries, 3) => panic!("it was tried for a network that is gone"),
        }
        booted.stop_from(clock).await;
    });
}
