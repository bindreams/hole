use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::Semaphore;

use super::{ClientEnd, TcpFlow};

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Runtime::new().unwrap()
}

fn sem() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(1024))
}

// AsyncRead / AsyncWrite ==============================================================================================

#[skuld::test]
fn read_receives_data_from_driver() {
    rt().block_on(async {
        let (mut stream, client) = TcpFlow::new(sem());
        client.try_send(b"hello".to_vec()).unwrap();

        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello");
    });
}

#[skuld::test]
fn write_sends_data_to_driver() {
    rt().block_on(async {
        let (mut stream, mut client) = TcpFlow::new(sem());
        stream.write_all(b"world").await.unwrap();

        let data = client.try_recv().unwrap();
        assert_eq!(data, b"world");
    });
}

#[skuld::test]
fn partial_read_buffers_remainder() {
    rt().block_on(async {
        let (mut stream, client) = TcpFlow::new(sem());
        client.try_send(b"abcdef".to_vec()).unwrap();

        // Read only 3 bytes — the remaining 3 should be buffered internally.
        let mut buf = [0u8; 3];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(n, 3);
        assert_eq!(&buf[..n], b"abc");

        // Second read should return the buffered remainder.
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(n, 3);
        assert_eq!(&buf[..n], b"def");
    });
}

#[skuld::test]
fn read_returns_eof_when_channel_closed() {
    rt().block_on(async {
        let (mut stream, client) = TcpFlow::new(sem());
        drop(client);

        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(n, 0);
    });
}

#[skuld::test]
fn shutdown_closes_write_channel() {
    rt().block_on(async {
        let (mut stream, mut client) = TcpFlow::new(sem());
        stream.shutdown().await.unwrap();

        assert_eq!(client.try_recv(), Err(TryRecvError::Disconnected));
    });
}

// The client's end ====================================================================================================

#[skuld::test]
fn the_clients_end_waits_neither_for_its_bytes_to_be_read_nor_for_the_flows_writes() {
    for how in [ClientEnd::Finished, ClientEnd::Reset] {
        for writes_shut_down in [false, true] {
            let (mut stream, client) = TcpFlow::new(sem());
            client.try_send(b"abc".to_vec()).unwrap();
            if writes_shut_down {
                rt().block_on(stream.shutdown()).unwrap();
            }
            let mut end = pin!(stream.client_end());
            let mut cx = Context::from_waker(Waker::noop());
            assert!(end.as_mut().poll(&mut cx).is_pending());

            client.end(how, b"def".to_vec());
            assert_eq!(end.as_mut().poll(&mut cx), Poll::Ready(how));

            let mut read = Vec::new();
            rt().block_on(stream.read_to_end(&mut read)).unwrap();
            assert_eq!(read, b"abcdef");
        }
    }
}

#[skuld::test]
fn a_client_that_only_finished_sending_has_not_ended() {
    let (mut stream, mut client) = TcpFlow::new(sem());
    let mut end = pin!(stream.client_end());
    let mut cx = Context::from_waker(Waker::noop());

    client.finish_sending();
    assert_eq!(rt().block_on(stream.read(&mut [0; 16])).unwrap(), 0, "its bytes end");
    assert!(end.as_mut().poll(&mut cx).is_pending());

    client.end(ClientEnd::Finished, vec![]);
    assert_eq!(end.as_mut().poll(&mut cx), Poll::Ready(ClientEnd::Finished));
}

#[skuld::test]
fn a_client_dropped_without_a_word_counts_as_reset() {
    let (stream, client) = TcpFlow::new(sem());
    drop(client);
    assert_eq!(rt().block_on(stream.client_end()), ClientEnd::Reset);
}

/// The bytes wait in three places in turn: the channel, what a peek or a short read left over, and the client's last ones.
#[skuld::test]
fn unread_bytes_are_seen_wherever_they_wait() {
    rt().block_on(async {
        let (mut stream, client) = TcpFlow::new(sem());
        assert!(!stream.has_unread());
        client.try_send(b"ab".to_vec()).unwrap();
        assert!(stream.has_unread(), "in the channel");
        stream.peek(2, Duration::from_millis(100)).await.unwrap();
        assert!(stream.has_unread(), "peeked");
        client.end(ClientEnd::Reset, b"cd".to_vec());

        let mut two = [0u8; 2];
        stream.read_exact(&mut two).await.unwrap();
        assert!(stream.has_unread(), "the client's last bytes");
        stream.read_exact(&mut two).await.unwrap();
        assert_eq!(&two, b"cd");
        assert!(!stream.has_unread());
    });
}

#[skuld::test]
fn peek_sees_the_clients_last_bytes() {
    rt().block_on(async {
        let (mut stream, client) = TcpFlow::new(sem());
        client.try_send(b"abc".to_vec()).unwrap();
        client.end(ClientEnd::Reset, b"def".to_vec());
        assert_eq!(stream.peek(16, Duration::from_secs(60)).await.unwrap(), b"abcdef");
    });
}

/// The farewell is set a moment before the channel closes, and the Router may read in between. A second sender holds the
/// channel open here.
#[skuld::test]
fn a_farewell_ends_the_reads_while_the_channel_is_still_open() {
    for rest in [b"def".as_slice(), b""] {
        let (mut stream, client) = TcpFlow::new(sem());
        client.try_send(b"abc".to_vec()).unwrap();
        let _still_open = client.to_router.clone();
        client.end(ClientEnd::Reset, rest.to_vec());

        let mut read = Vec::new();
        let done = pin!(stream.read_to_end(&mut read)).poll(&mut Context::from_waker(Waker::noop()));
        assert!(
            matches!(done, Poll::Ready(Ok(_))),
            "the read waits for more than the client sent"
        );
        assert_eq!(read, [b"abc", rest].concat());
        assert!(!stream.has_unread());
    }
}

/// [`a_farewell_ends_the_reads_while_the_channel_is_still_open`] for `peek`.
#[skuld::test]
fn a_farewell_ends_a_peek_while_the_channel_is_still_open() {
    let rt = rt();
    let _timers = rt.enter();
    for rest in [b"def".as_slice(), b""] {
        let (mut stream, client) = TcpFlow::new(sem());
        client.try_send(b"abc".to_vec()).unwrap();
        let _still_open = client.to_router.clone();
        client.end(ClientEnd::Reset, rest.to_vec());

        let done = pin!(stream.peek(16, Duration::from_secs(60))).poll(&mut Context::from_waker(Waker::noop()));
        let Poll::Ready(peeked) = done else {
            panic!("the peek waits for more than the client sent")
        };
        assert_eq!(peeked.unwrap(), [b"abc", rest].concat());
    }
}

// peek ================================================================================================================

#[skuld::test]
fn peek_returns_available_bytes() {
    rt().block_on(async {
        let (mut stream, client) = TcpFlow::new(sem());
        client.try_send(b"GET / HTTP/1.1\r\n".to_vec()).unwrap();

        let peeked = stream.peek(16, Duration::from_millis(100)).await.unwrap();
        assert_eq!(peeked, b"GET / HTTP/1.1\r\n");
    });
}

#[skuld::test]
fn peek_does_not_consume_bytes_for_read() {
    rt().block_on(async {
        let (mut stream, client) = TcpFlow::new(sem());
        client.try_send(b"abcdef".to_vec()).unwrap();

        let peeked = stream.peek(6, Duration::from_millis(100)).await.unwrap();
        assert_eq!(peeked, b"abcdef");

        // Subsequent read() must still see the peeked bytes.
        let mut buf = [0u8; 6];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(n, 6);
        assert_eq!(&buf[..n], b"abcdef");
    });
}

#[skuld::test]
fn peek_times_out_returning_partial_bytes() {
    rt().block_on(async {
        let (mut stream, client) = TcpFlow::new(sem());
        // Only 3 bytes arrive — ask for 10 with a short timeout.
        client.try_send(b"abc".to_vec()).unwrap();

        let peeked = stream.peek(10, Duration::from_millis(50)).await.unwrap();
        assert_eq!(peeked, b"abc");
    });
}

#[skuld::test]
fn peek_is_idempotent() {
    rt().block_on(async {
        let (mut stream, client) = TcpFlow::new(sem());
        client.try_send(b"abc".to_vec()).unwrap();

        let a = stream.peek(3, Duration::from_millis(100)).await.unwrap().to_vec();
        let b = stream.peek(3, Duration::from_millis(100)).await.unwrap().to_vec();
        assert_eq!(a, b);
        assert_eq!(a, b"abc");
    });
}

#[skuld::test]
fn peek_extends_buffer_on_subsequent_call() {
    rt().block_on(async {
        let (mut stream, client) = TcpFlow::new(sem());
        client.try_send(b"abc".to_vec()).unwrap();

        let first = stream.peek(3, Duration::from_millis(100)).await.unwrap().to_vec();
        assert_eq!(first, b"abc");

        // More data arrives — a second peek with a larger `n` sees both.
        client.try_send(b"def".to_vec()).unwrap();
        let second = stream.peek(6, Duration::from_millis(100)).await.unwrap().to_vec();
        assert_eq!(second, b"abcdef");
    });
}

#[skuld::test]
fn peek_on_closed_channel_returns_what_is_buffered() {
    rt().block_on(async {
        let (mut stream, client) = TcpFlow::new(sem());
        client.try_send(b"xy".to_vec()).unwrap();
        drop(client);

        let peeked = stream.peek(100, Duration::from_millis(100)).await.unwrap();
        assert_eq!(peeked, b"xy");
    });
}
