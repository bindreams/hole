//! What the server sees, and what the app receives, when the app finishes sending.
//!
//! All but the last test run the relay over an in-memory pipe until no task can go on. Only that shows an end that was
//! NOT passed on: over a real socket, an end the server has not seen may still be on its way.

use std::cell::RefCell;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use futures::executor::LocalPool;
use futures::task::LocalSpawnExt as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::{mpsc, Semaphore};

use super::*;
use crate::test_support::socks5_dns_upstream::accept_connect;

const REQUEST: &[u8] = b"request";

fn endpoint(addr: SocketAddr, carries_half_close: bool) -> Socks5Endpoint {
    Socks5Endpoint::new(addr, Some("test-plugin".into()), true, carries_half_close)
}

/// Longer than one read of the relay.
fn answer() -> Vec<u8> {
    (0..100_000u32).map(|i| (i % 251) as u8).collect()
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
    fn new(carries_half_close: bool) -> Self {
        let (upstream, server) = tokio::io::duplex(256 * 1024);
        let (mut flow, from_app, to_app) = TcpFlow::new(Arc::new(Semaphore::new(1)));
        let endpoint = endpoint(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1080), carries_half_close);
        let result = Rc::new(RefCell::new(None));
        let slot = Rc::clone(&result);
        let pool = LocalPool::new();
        pool.spawner()
            .spawn_local(async move {
                let outcome = endpoint.relay(&mut flow, upstream).await;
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

// The way to the server does not carry a half close ===================================================================

#[skuld::test]
fn an_end_the_chain_cannot_carry_is_held_back_and_the_whole_answer_arrives() {
    let mut relay = Relay::new(false);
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
fn a_held_connection_ends_when_the_app_is_gone() {
    let mut relay = Relay::new(false);
    relay.app_sends(REQUEST);
    relay.app_finishes_sending();
    assert_eq!(relay.at_server(), (REQUEST.to_vec(), false));
    relay.assert_running();

    // The server stays silent.
    relay.app_goes_away();
    relay.assert_ended();
    assert_eq!(relay.at_server(), (vec![], true));
}

#[skuld::test]
fn what_the_app_sent_before_it_went_away_reaches_the_server() {
    let mut relay = Relay::new(false);
    relay.app_sends(REQUEST);
    relay.app_sends(b" and its rest");
    relay.app_goes_away();
    assert_eq!(relay.at_server(), (b"request and its rest".to_vec(), true));
    relay.assert_ended();
}

// The way to the server carries a half close ==========================================================================

#[skuld::test]
fn an_end_the_chain_carries_reaches_the_server_and_the_answer_still_arrives() {
    let mut relay = Relay::new(true);
    relay.app_sends(REQUEST);
    assert_eq!(relay.at_server(), (REQUEST.to_vec(), false));
    relay.app_finishes_sending();
    assert_eq!(relay.at_server(), (vec![], true), "the server sees the app's end");

    relay.server_sends(&answer());
    assert!(relay.at_app() == (answer(), false), "the whole answer, and no end yet");
    relay.server_ends();
    assert_eq!(relay.at_app(), (vec![], true));
    relay.assert_ended();
}

/// `sslocal` drops a connection that ends before its first byte.
#[skuld::test]
fn an_end_before_the_first_byte_is_held_back_on_every_chain() {
    for carries_half_close in [false, true] {
        let mut relay = Relay::new(carries_half_close);
        relay.app_finishes_sending();
        assert_eq!(relay.at_server(), (vec![], false), "the server sees no end");

        relay.server_sends(b"banner");
        assert_eq!(relay.at_app(), (b"banner".to_vec(), false));
        relay.server_ends();
        assert_eq!(relay.at_app(), (vec![], true));
        relay.assert_ended();
    }
}

// The server ends first ===============================================================================================

#[skuld::test]
fn an_app_still_sending_after_the_server_ended_is_heard_to_its_end() {
    for carries_half_close in [false, true] {
        let mut relay = Relay::new(carries_half_close);
        relay.app_sends(REQUEST);
        relay.server_sends(b"answer");
        relay.server_ends();
        assert_eq!(relay.at_app(), (b"answer".to_vec(), true));

        relay.app_sends(b" and its rest");
        assert_eq!(relay.at_server(), (b"request and its rest".to_vec(), false));
        relay.assert_running();

        relay.app_finishes_sending();
        relay.assert_ended();
        assert_eq!(relay.at_server(), (vec![], true));
    }
}

// Over a real socket ==================================================================================================

#[skuld::test]
async fn an_app_that_finished_sending_gets_its_answer_from_a_socks5_server() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let endpoint = endpoint(listener.local_addr().unwrap(), false);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        accept_connect(&mut stream).await.unwrap();
        let mut request = [0u8; REQUEST.len()];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(request, REQUEST);
        stream.write_all(&answer()).await.unwrap();
    });

    let (mut flow, from_app, mut to_app) = TcpFlow::new(Arc::new(Semaphore::new(1)));
    from_app.try_send(REQUEST.to_vec()).unwrap();
    drop(from_app);
    let app = async {
        let mut received = Vec::new();
        while let Some(chunk) = to_app.recv().await {
            received.extend(chunk);
        }
        received
    };
    let dst = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 80);
    let (served, received) = tokio::join!(
        async {
            let served = endpoint.serve_tcp(&mut flow, dst).await;
            // As the engine's router task does, so a failed relay ends the app's reads.
            drop(flow);
            served
        },
        app
    );

    served.unwrap();
    server.await.unwrap();
    assert!(received == answer(), "{} bytes, or altered", received.len());
}
