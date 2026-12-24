//! What the server sees, what the app receives, and when the relay ends, as the app finishes sending or goes away.
//!
//! The relay runs over an in-memory pipe until no task can go on. Only that shows an end that was NOT passed on, or a
//! relay that has NOT ended: over a real socket, either may still be on its way.

use std::cell::RefCell;
use std::future::ready;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use futures::executor::LocalPool;
use futures::stream;
use futures::task::LocalSpawnExt as _;
use hole_common::plugin::HalfClose;
use tokio::io::{join, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::Semaphore;
use tokio::task::{consume_budget, yield_now};
use tokio_util::io::StreamReader;
use tun_engine::ClientSide;

use super::super::test_support::{answer, REQUEST};
use super::super::{InterfaceEndpoint, Socks5Endpoint};
use super::*;

/// What the pipe between the relay and the server holds, each way.
const PIPE: usize = 256 * 1024;

/// The way a flow leaves Hole.
#[derive(Clone, Copy, Debug)]
enum Way {
    Proxy(HalfClose),
    Bypass,
}

const HOLDING_PROXY: Way = Way::Proxy(HalfClose::Lost);
const CARRYING_PROXY: Way = Way::Proxy(HalfClose::Carried);
const EVERY_WAY: [Way; 3] = [HOLDING_PROXY, CARRYING_PROXY, Way::Bypass];

impl Way {
    /// Serve `flow` as the endpoint does, with the upstream connected at once.
    async fn serve<U>(self, flow: &mut TcpFlow, upstream: U) -> io::Result<()>
    where
        U: AsyncRead + AsyncWrite + Unpin,
    {
        let connect = ready(Ok(upstream));
        match self {
            Way::Proxy(half_close) => {
                let sslocal = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1080);
                Socks5Endpoint::new(sslocal, Some("test-plugin".into()), true, half_close)
                    .serve_over(flow, connect)
                    .await
            }
            Way::Bypass => InterfaceEndpoint::serve_over(flow, connect).await,
        }
    }
}

/// Longer than the pipe, so part of it stays in Hole until the server reads.
fn long_request() -> Vec<u8> {
    (0..2 * PIPE).map(|i| (i % 251) as u8).collect()
}

/// An app and a server joined by the relay, with the test in the place of both.
struct Relay {
    pool: LocalPool,
    /// `None` once the app's connection is gone.
    app: Option<ClientSide>,
    server: DuplexStream,
    /// What the relay returned, once it did.
    result: Rc<RefCell<Option<io::Result<()>>>>,
}

impl Relay {
    fn new(way: Way) -> Self {
        let (upstream, server) = tokio::io::duplex(PIPE);
        Self::over(way, upstream, server)
    }

    /// Every write to the server fails, and what the server sends still arrives.
    fn with_a_server_that_takes_nothing(way: Way) -> Self {
        let (answers, server) = tokio::io::duplex(PIPE);
        let (requests, _) = tokio::io::duplex(PIPE);
        Self::over(way, join(answers, requests), server)
    }

    fn over(way: Way, upstream: impl AsyncRead + AsyncWrite + Unpin + 'static, server: DuplexStream) -> Self {
        let (mut flow, app) = TcpFlow::new(Arc::new(Semaphore::new(1)));
        let result = Rc::new(RefCell::new(None));
        let slot = Rc::clone(&result);
        let pool = LocalPool::new();
        pool.spawner()
            .spawn_local(async move {
                let outcome = way.serve(&mut flow, upstream).await;
                *slot.borrow_mut() = Some(outcome);
            })
            .unwrap();
        Self {
            pool,
            app: Some(app),
            server,
            result,
        }
    }

    fn app(&mut self) -> &mut ClientSide {
        self.app.as_mut().expect("the app is still there")
    }

    fn app_sends(&mut self, bytes: &[u8]) {
        self.app().try_send(bytes.to_vec()).unwrap();
    }

    fn app_finishes_sending(&mut self) {
        self.app().finish_sending();
    }

    /// The app's connection is gone, after its FIN or without one. `rest` is what its socket still held.
    fn app_goes(&mut self, end: ClientEnd, rest: &[u8]) {
        self.app.take().expect("the app is still there").end(end, rest.to_vec());
    }

    fn server_sends(&mut self, bytes: &[u8]) {
        self.pool.run_until(self.server.write_all(bytes)).unwrap();
    }

    /// Send until the relay takes no more.
    fn server_fills_the_way_to_the_app(&mut self) {
        while self.server_offers(&[7; 8192]) > 0 {}
    }

    /// Send as much of `bytes` as the way takes now. Returns how much that was.
    fn server_offers(&mut self, bytes: &[u8]) -> usize {
        self.pool.run_until_stalled();
        match Pin::new(&mut self.server).poll_write(&mut Context::from_waker(Waker::noop()), bytes) {
            Poll::Pending => 0,
            Poll::Ready(written) => written.unwrap(),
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
            match self.app().try_recv() {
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

    /// Ended because the app reset, with bytes the server did not take.
    fn assert_cut_off(&mut self) {
        self.assert_failed(io::ErrorKind::ConnectionReset);
    }

    fn assert_failed(&mut self, kind: io::ErrorKind) {
        self.pool.run_until_stalled();
        let result = self.result.borrow();
        assert!(
            matches!(&*result, Some(Err(e)) if e.kind() == kind),
            "the relay has not ended with {kind:?}: {result:?}"
        );
    }
}

// The server takes no more of the request =============================================================================

/// A server that refuses an upload answers and closes while the app is still sending.
#[skuld::test]
fn an_answer_that_is_there_when_the_upload_fails_reaches_the_app() {
    for way in EVERY_WAY {
        let mut relay = Relay::with_a_server_that_takes_nothing(way);
        relay.app_sends(REQUEST);
        relay.server_sends(&answer());
        relay.server_ends();
        let (received, ended) = relay.at_app();
        assert!(
            received == answer() && ended,
            "{} bytes, end: {ended}, {way:?}",
            received.len()
        );
        // It may read its answer only after its whole request.
        for _ in 0..200 {
            relay.app_sends(REQUEST);
            relay.assert_running();
        }
        relay.app_finishes_sending();
        relay.assert_failed(io::ErrorKind::BrokenPipe);
    }
}

/// The app's own end arrives only behind the rest of its request.
#[skuld::test]
fn after_a_failed_upload_the_app_is_heard_until_it_is_gone() {
    for way in EVERY_WAY {
        for end in [ClientEnd::Finished, ClientEnd::Reset] {
            let mut relay = Relay::with_a_server_that_takes_nothing(way);
            for _ in 0..200 {
                relay.app_sends(REQUEST);
                relay.assert_running();
            }
            relay.server_sends(b"answer");
            assert_eq!(relay.at_app(), (b"answer".to_vec(), false), "{way:?}");
            if end == ClientEnd::Finished {
                relay.app_finishes_sending();
            }
            relay.server_sends(b" and its rest");
            assert_eq!(relay.at_app(), (b" and its rest".to_vec(), false), "{way:?}");
            relay.assert_running();

            relay.app_goes(end, b"");
            relay.assert_failed(io::ErrorKind::BrokenPipe);
        }
    }
}

/// The engine then answers what the app still sends.
#[skuld::test]
fn a_connection_that_fails_both_ways_ends_at_once_although_the_app_still_sends() {
    for way in EVERY_WAY {
        let reset = stream::iter([Err::<&[u8], _>(io::Error::from(io::ErrorKind::ConnectionReset))]);
        let (requests, server) = tokio::io::duplex(PIPE);
        let (_, nobody) = tokio::io::duplex(PIPE);
        drop(server);
        let mut relay = Relay::over(way, join(StreamReader::new(reset), requests), nobody);
        relay.app_sends(REQUEST);
        relay.assert_failed(io::ErrorKind::ConnectionReset);
    }
}

#[skuld::test]
fn an_upload_that_fails_after_the_answer_has_ended_is_taken_to_its_end() {
    for way in EVERY_WAY {
        let mut relay = Relay::with_a_server_that_takes_nothing(way);
        relay.server_ends();
        assert_eq!(relay.at_app(), (vec![], true), "{way:?}");
        for _ in 0..200 {
            relay.app_sends(REQUEST);
            relay.assert_running();
        }
        relay.app_finishes_sending();
        relay.assert_failed(io::ErrorKind::BrokenPipe);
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

/// The app finishes sending while the relay waits for it to read, and reads everything after that.
#[skuld::test]
fn an_answer_the_app_is_slow_to_read_loses_no_byte_when_the_app_finishes_sending() {
    for way in EVERY_WAY {
        let mut relay = Relay::new(way);
        relay.app_sends(REQUEST);
        let mut sent = Vec::new();
        loop {
            let chunk: Vec<u8> = (sent.len()..sent.len() + 8192).map(|i| (i % 251) as u8).collect();
            let taken = relay.server_offers(&chunk);
            if taken == 0 {
                break;
            }
            sent.extend_from_slice(&chunk[..taken]);
        }
        relay.app_finishes_sending();
        relay.assert_running();
        relay.server_ends();

        let (received, ended) = relay.at_app();
        assert!(ended, "{way:?}");
        assert!(received == sent, "{} of {} bytes: {way:?}", received.len(), sent.len());
        relay.assert_ended();
    }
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

        relay.app_goes(ClientEnd::Finished, b"");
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

        relay.app_goes(ClientEnd::Finished, b"");
        relay.assert_ended();
    }
}

#[skuld::test]
fn what_the_app_sent_before_it_went_away_reaches_the_server() {
    for way in EVERY_WAY {
        for end in [ClientEnd::Finished, ClientEnd::Reset] {
            let mut relay = Relay::new(way);
            relay.app_sends(REQUEST);
            relay.app_goes(end, b" and its rest");
            assert_eq!(
                relay.at_server(),
                (b"request and its rest".to_vec(), true),
                "{way:?}, {end:?}"
            );
            relay.assert_ended();
        }
    }
}

#[skuld::test]
fn an_app_that_finished_leaves_its_whole_request_to_a_server_that_reads_late() {
    for way in EVERY_WAY {
        let request = long_request();
        let mut relay = Relay::new(way);
        relay.app_sends(&request);
        relay.app_goes(ClientEnd::Finished, b"");
        // The server has not read a byte.
        relay.assert_running();

        assert!(
            relay.at_server() == (request, true),
            "the whole request, then the end: {way:?}"
        );
        relay.assert_ended();
    }
}

#[skuld::test]
fn an_app_that_finished_leaves_its_whole_request_to_a_server_that_writes_before_it_reads() {
    for way in EVERY_WAY {
        let request = long_request();
        let mut relay = Relay::new(way);
        relay.app_sends(&request);
        relay.app_goes(ClientEnd::Finished, b"");

        let mut answer = vec![7; 3 * PIPE];
        while !answer.is_empty() {
            let taken = relay.server_offers(&answer);
            assert!(taken > 0, "{} bytes of the answer are stuck: {way:?}", answer.len());
            answer.drain(..taken);
        }
        relay.assert_running();

        assert!(
            relay.at_server() == (request, true),
            "the whole request, then the end: {way:?}"
        );
        relay.assert_ended();
    }
}

#[derive(Clone, Copy, Debug)]
enum Server {
    Silent,
    /// Its answer fills everything between it and the app.
    Sending,
    EndedItsAnswer,
}

/// The app resets with part of a long request unsent. The server never reads.
#[skuld::test]
fn an_app_that_resets_does_not_wait_for_a_server_that_never_reads() {
    for way in EVERY_WAY {
        for server in [Server::Silent, Server::Sending, Server::EndedItsAnswer] {
            let request = long_request();
            let mut relay = Relay::new(way);
            relay.app_sends(&request);
            match server {
                Server::Silent => {}
                Server::Sending => relay.server_fills_the_way_to_the_app(),
                Server::EndedItsAnswer => {
                    relay.server_ends();
                    assert_eq!(relay.at_app(), (vec![], true));
                }
            }
            relay.assert_running();

            relay.app_goes(ClientEnd::Reset, b"");
            relay.assert_cut_off();
            assert!(
                relay.at_server() == (request[..PIPE].to_vec(), true),
                "what was on its way, then the end: {way:?}, {server:?}"
            );
        }
    }
}

/// The app's last bytes and the answer that finds it gone are both waiting when the relay runs.
#[skuld::test]
fn last_bytes_the_server_has_room_for_are_sent_although_an_answer_arrives_too() {
    for way in EVERY_WAY {
        let mut relay = Relay::new(way);
        relay.assert_running();
        relay.app_sends(REQUEST);
        relay.app_goes(ClientEnd::Reset, b"");
        relay.server_sends(b"answer");
        assert_eq!(relay.at_server(), (REQUEST.to_vec(), true), "{way:?}");
        relay.assert_ended();
    }
}

/// Tokio lets a task do only so much before it must yield, and makes its sockets and channels look busy after that. The
/// relay meets the reset at every point of that budget.
#[skuld::test]
async fn last_bytes_the_server_has_room_for_are_sent_on_a_used_up_budget() {
    const CHUNKS: usize = 8;
    // Tokio's budget is 128 steps, so some of these runs start in the next one.
    for used in 0..=128 {
        for way in EVERY_WAY {
            let (upstream, mut server) = tokio::io::duplex(PIPE);
            let (mut flow, app) = TcpFlow::new(Arc::new(Semaphore::new(1)));
            for _ in 0..CHUNKS {
                app.try_send(REQUEST.to_vec()).unwrap();
            }
            app.end(ClientEnd::Reset, vec![]);
            server.write_all(b"answer").await.unwrap();

            yield_now().await;
            for _ in 0..used {
                consume_budget().await;
            }
            let served = way.serve(&mut flow, upstream).await;
            let mut received = Vec::new();
            server.read_to_end(&mut received).await.unwrap();
            assert_eq!(
                received,
                REQUEST.repeat(CHUNKS),
                "{way:?} after {used} steps: {served:?}"
            );
            served.unwrap();
        }
    }
}

/// Only the server's reading ends this wait: the request is whole at the app's side, so cutting it would lose data.
#[skuld::test]
fn an_app_that_finished_waits_for_a_server_that_never_reads() {
    for way in EVERY_WAY {
        let mut relay = Relay::new(way);
        relay.app_sends(&long_request());
        relay.server_fills_the_way_to_the_app();
        relay.app_goes(ClientEnd::Finished, b"");
        relay.assert_running();
        relay.server_ends();
        relay.assert_running();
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
