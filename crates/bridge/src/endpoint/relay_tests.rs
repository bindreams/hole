//! What the server sees, what the app receives, and when the relay ends, as the app finishes sending or goes away.
//!
//! The relay runs over an in-memory pipe until no task can go on. Only that shows an end that was NOT passed on, or a
//! relay that has NOT ended: over a real socket, either may still be on its way.

use std::cell::RefCell;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use futures::executor::LocalPool;
use futures::task::LocalSpawnExt as _;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::{mpsc, Semaphore};

use super::super::{InterfaceEndpoint, Socks5Endpoint};
use super::*;

const REQUEST: &[u8] = b"request";

/// What the pipe between the relay and the server holds, each way.
const PIPE: usize = 256 * 1024;

/// The way a flow leaves Hole.
#[derive(Clone, Copy, Debug)]
enum Way {
    Proxy { carries_half_close: bool },
    Bypass,
}

const HOLDING_PROXY: Way = Way::Proxy {
    carries_half_close: false,
};
const CARRYING_PROXY: Way = Way::Proxy {
    carries_half_close: true,
};
const EVERY_WAY: [Way; 3] = [HOLDING_PROXY, CARRYING_PROXY, Way::Bypass];

/// Longer than one read of the relay.
fn answer() -> Vec<u8> {
    (0..100_000u32).map(|i| (i % 251) as u8).collect()
}

/// Longer than the pipe, so part of it stays in Hole until the server reads.
fn long_request() -> Vec<u8> {
    (0..2 * PIPE).map(|i| (i % 251) as u8).collect()
}

/// An app and a server joined by the relay, with the test in the place of both.
struct Relay {
    pool: LocalPool,
    /// `None` once the app has finished sending.
    from_app: Option<mpsc::Sender<Vec<u8>>>,
    /// `None` once the app's connection is gone.
    to_app: Option<mpsc::Receiver<Vec<u8>>>,
    server: DuplexStream,
    /// What the relay returned, once it did.
    result: Rc<RefCell<Option<io::Result<()>>>>,
}

impl Relay {
    fn new(way: Way) -> Self {
        let (upstream, server) = tokio::io::duplex(PIPE);
        let (mut flow, from_app, to_app) = TcpFlow::new(Arc::new(Semaphore::new(1)));
        let result = Rc::new(RefCell::new(None));
        let slot = Rc::clone(&result);
        let pool = LocalPool::new();
        pool.spawner()
            .spawn_local(async move {
                let outcome = match way {
                    Way::Proxy { carries_half_close } => {
                        let sslocal = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1080);
                        Socks5Endpoint::new(sslocal, Some("test-plugin".into()), true, carries_half_close)
                            .relay(&mut flow, upstream)
                            .await
                    }
                    Way::Bypass => InterfaceEndpoint::relay(&mut flow, upstream).await,
                };
                *slot.borrow_mut() = Some(outcome);
            })
            .unwrap();
        Self {
            pool,
            from_app: Some(from_app),
            to_app: Some(to_app),
            server,
            result,
        }
    }

    fn app_sends(&mut self, bytes: &[u8]) {
        let from_app = self.from_app.as_ref().expect("the app is still sending");
        from_app.try_send(bytes.to_vec()).unwrap();
    }

    fn app_finishes_sending(&mut self) {
        self.from_app = None;
    }

    fn app_goes_away(&mut self) {
        self.from_app = None;
        self.to_app = None;
    }

    fn server_sends(&mut self, bytes: &[u8]) {
        self.pool.run_until(self.server.write_all(bytes)).unwrap();
    }

    /// Send until the relay takes no more.
    fn server_fills_the_way_to_the_app(&mut self) {
        loop {
            self.pool.run_until_stalled();
            match Pin::new(&mut self.server).poll_write(&mut Context::from_waker(Waker::noop()), &[7; 8192]) {
                Poll::Pending => return,
                Poll::Ready(written) => assert!(written.unwrap() > 0),
            }
        }
    }

    fn server_ends(&mut self) {
        self.pool.run_until(self.server.shutdown()).unwrap();
    }

    /// What has reached the server since the last call, once the relay can do no more: the bytes, and whether the end
    /// follows them.
    fn at_server(&mut self) -> (Vec<u8>, bool) {
        let mut bytes = Vec::new();
        loop {
            self.pool.run_until_stalled();
            let mut chunk = [0u8; 8192];
            let mut buf = ReadBuf::new(&mut chunk);
            match Pin::new(&mut self.server).poll_read(&mut Context::from_waker(Waker::noop()), &mut buf) {
                Poll::Pending => return (bytes, false),
                Poll::Ready(read) => {
                    read.unwrap();
                    if buf.filled().is_empty() {
                        return (bytes, true);
                    }
                    bytes.extend_from_slice(buf.filled());
                }
            }
        }
    }

    /// [`at_server`](Self::at_server) for the app.
    fn at_app(&mut self) -> (Vec<u8>, bool) {
        let mut bytes = Vec::new();
        loop {
            self.pool.run_until_stalled();
            match self.to_app.as_mut().expect("the app is still there").try_recv() {
                Ok(chunk) => bytes.extend(chunk),
                Err(TryRecvError::Empty) => return (bytes, false),
                Err(TryRecvError::Disconnected) => return (bytes, true),
            }
        }
    }

    fn assert_running(&mut self) {
        self.pool.run_until_stalled();
        let result = self.result.borrow();
        assert!(result.is_none(), "the relay ended early: {result:?}");
    }

    fn assert_ended(&mut self) {
        self.pool.run_until_stalled();
        let result = self.result.borrow();
        assert!(
            matches!(*result, Some(Ok(()))),
            "the relay has not ended well: {result:?}"
        );
    }
}

// The app has finished sending ========================================================================================

#[skuld::test]
fn an_end_the_chain_cannot_carry_is_held_back_and_the_whole_answer_arrives() {
    let mut relay = Relay::new(HOLDING_PROXY);
    relay.app_sends(REQUEST);
    relay.app_finishes_sending();
    assert_eq!(
        relay.at_server(),
        (REQUEST.to_vec(), false),
        "the server sees the request and no end"
    );

    relay.server_sends(&answer());
    assert!(relay.at_app() == (answer(), false), "the whole answer, and no end yet");
    assert_eq!(relay.at_server(), (vec![], false), "still no end");

    relay.server_ends();
    assert_eq!(relay.at_app(), (vec![], true));
    relay.assert_ended();
    assert_eq!(relay.at_server(), (vec![], true), "the server's side is closed too");
}

#[skuld::test]
fn an_end_the_way_carries_reaches_the_server_and_the_answer_still_arrives() {
    for way in [CARRYING_PROXY, Way::Bypass] {
        let mut relay = Relay::new(way);
        relay.app_sends(REQUEST);
        assert_eq!(relay.at_server(), (REQUEST.to_vec(), false), "{way:?}");
        relay.app_finishes_sending();
        assert_eq!(relay.at_server(), (vec![], true), "the server sees the end: {way:?}");

        relay.server_sends(&answer());
        assert!(
            relay.at_app() == (answer(), false),
            "the whole answer, and no end yet: {way:?}"
        );
        relay.server_ends();
        assert_eq!(relay.at_app(), (vec![], true), "{way:?}");
        relay.assert_ended();
    }
}

/// `sslocal` drops a connection that ends before its first byte.
#[skuld::test]
fn an_end_before_the_first_byte_is_held_back_from_every_proxy() {
    for way in [HOLDING_PROXY, CARRYING_PROXY] {
        let mut relay = Relay::new(way);
        relay.app_finishes_sending();
        assert_eq!(relay.at_server(), (vec![], false), "the server sees no end: {way:?}");

        relay.server_sends(b"banner");
        assert_eq!(relay.at_app(), (b"banner".to_vec(), false), "{way:?}");
        relay.server_ends();
        assert_eq!(relay.at_app(), (vec![], true), "{way:?}");
        relay.assert_ended();
    }
}

#[skuld::test]
fn an_end_before_the_first_byte_is_passed_on_by_the_bypass() {
    let mut relay = Relay::new(Way::Bypass);
    relay.app_finishes_sending();
    assert_eq!(relay.at_server(), (vec![], true), "the server sees the end");

    relay.server_sends(b"banner");
    assert_eq!(relay.at_app(), (b"banner".to_vec(), false));
    relay.server_ends();
    assert_eq!(relay.at_app(), (vec![], true));
    relay.assert_ended();
}

// The app is gone =====================================================================================================

/// The app finishes sending, after its first byte or before it, and goes away later. The server stays silent.
fn assert_a_silent_server_does_not_keep_the_connection(way: Way) {
    for request in [REQUEST, b""] {
        let mut relay = Relay::new(way);
        if !request.is_empty() {
            relay.app_sends(request);
        }
        relay.app_finishes_sending();
        assert_eq!(relay.at_server().0, request);
        relay.assert_running();

        relay.app_goes_away();
        relay.assert_ended();
        assert_eq!(relay.at_server(), (vec![], true));
    }
}

#[skuld::test]
fn an_app_that_is_gone_ends_a_connection_through_a_proxy_that_holds_ends_back() {
    assert_a_silent_server_does_not_keep_the_connection(HOLDING_PROXY);
}

#[skuld::test]
fn an_app_that_is_gone_ends_a_connection_through_a_proxy_that_carries_ends() {
    assert_a_silent_server_does_not_keep_the_connection(CARRYING_PROXY);
}

#[skuld::test]
fn an_app_that_is_gone_ends_a_bypassed_connection() {
    assert_a_silent_server_does_not_keep_the_connection(Way::Bypass);
}

/// The answer fills everything between the server and the app, so the relay is waiting for the app to read.
#[skuld::test]
fn an_app_that_goes_away_with_its_answer_unread_ends_the_connection() {
    for way in EVERY_WAY {
        let mut relay = Relay::new(way);
        relay.app_sends(REQUEST);
        relay.app_finishes_sending();
        assert_eq!(relay.at_server().0, REQUEST, "{way:?}");
        relay.server_fills_the_way_to_the_app();
        relay.assert_running();

        relay.app_goes_away();
        relay.assert_ended();
    }
}

#[skuld::test]
fn what_the_app_sent_before_it_went_away_reaches_the_server() {
    for way in EVERY_WAY {
        let mut relay = Relay::new(way);
        relay.app_sends(REQUEST);
        relay.app_sends(b" and its rest");
        relay.app_goes_away();
        assert_eq!(relay.at_server(), (b"request and its rest".to_vec(), true), "{way:?}");
        relay.assert_ended();
    }
}

#[skuld::test]
fn an_app_that_goes_away_leaves_its_whole_request_to_a_silent_server() {
    for way in EVERY_WAY {
        let request = long_request();
        let mut relay = Relay::new(way);
        relay.app_sends(&request);
        relay.app_goes_away();
        relay.assert_running();

        let (received, ended) = relay.at_server();
        assert!(ended, "the end follows the request: {way:?}");
        assert!(
            received == request,
            "{} of {} bytes: {way:?}",
            received.len(),
            request.len()
        );
        relay.assert_ended();
    }
}

#[skuld::test]
fn an_answer_that_finds_the_app_gone_ends_the_connection_with_the_request_half_sent() {
    for way in EVERY_WAY {
        let request = long_request();
        let mut relay = Relay::new(way);
        relay.app_sends(&request);
        relay.app_goes_away();
        relay.assert_running();

        relay.server_sends(b"answer");
        relay.assert_ended();
        assert!(
            relay.at_server() == (request[..PIPE].to_vec(), true),
            "what was on its way, then the end: {way:?}"
        );
    }
}

/// The answer is already waiting for the app to read when the app goes away.
#[skuld::test]
fn an_answer_left_waiting_by_the_app_ends_the_connection_with_the_request_half_sent() {
    for way in EVERY_WAY {
        let mut relay = Relay::new(way);
        relay.app_sends(&long_request());
        relay.server_fills_the_way_to_the_app();
        relay.assert_running();

        relay.app_goes_away();
        relay.assert_ended();
    }
}

/// The app's last bytes and the answer that finds it gone are both waiting when the relay runs.
#[skuld::test]
fn last_bytes_the_server_has_room_for_are_sent_before_an_answer_ends_the_connection() {
    // Many times, because a relay that picks one of the two at random gets it right in some runs.
    for _ in 0..64 {
        for way in EVERY_WAY {
            let mut relay = Relay::new(way);
            relay.assert_running();
            relay.app_sends(REQUEST);
            relay.app_goes_away();
            relay.server_sends(b"answer");
            assert_eq!(relay.at_server(), (REQUEST.to_vec(), true), "{way:?}");
            relay.assert_ended();
        }
    }
}

// The server ends first ===============================================================================================

#[skuld::test]
fn an_app_still_sending_after_the_server_ended_is_heard_to_its_end() {
    for way in EVERY_WAY {
        let mut relay = Relay::new(way);
        relay.app_sends(REQUEST);
        relay.server_sends(b"answer");
        relay.server_ends();
        assert_eq!(relay.at_app(), (b"answer".to_vec(), true), "{way:?}");

        relay.app_sends(b" and its rest");
        assert_eq!(relay.at_server(), (b"request and its rest".to_vec(), false), "{way:?}");
        relay.assert_running();

        relay.app_finishes_sending();
        relay.assert_ended();
        assert_eq!(relay.at_server(), (vec![], true), "{way:?}");
    }
}
