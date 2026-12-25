//! What the source does with each kind of message. A socket pair stands for the kernel, which cannot be made to send a
//! chosen message; its own messages are `net_change_tests.rs`'s.

use std::future::{poll_fn, Future};
use std::io::ErrorKind;
use std::mem::{offset_of, size_of, MaybeUninit};
use std::os::unix::net::UnixDatagram;
use std::pin::pin;
use std::task::Poll;

use super::*;

/// A message of this type, with nothing else in it.
fn message(kind: c_int) -> Vec<u8> {
    let mut message = vec![0; size_of::<libc::rt_msghdr>()];
    message[offset_of!(libc::rt_msghdr, rtm_type)] = u8::try_from(kind).expect("a message type is one byte");
    message
}

/// Runs `test` with a source, the end that sends to it, and a second handle on the source's socket.
fn with_source<F: Future<Output = ()>>(test: impl FnOnce(Source, UnixDatagram, Socket) -> F) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .expect("HARNESS: build tokio runtime");
    runtime.block_on(async {
        let (kernel, socket) = UnixDatagram::pair().expect("HARNESS: a socket pair");
        let socket = Socket::from(socket);
        let same_socket = socket.try_clone().expect("HARNESS: a second handle");
        let source = Source::over(socket).expect("the source");
        test(source, kernel, same_socket).await;
    });
}

fn is_empty(socket: &Socket) -> bool {
    match socket.recv_with_flags(&mut [MaybeUninit::uninit()], libc::MSG_PEEK | libc::MSG_DONTWAIT) {
        Ok(_) => false,
        Err(e) if e.kind() == ErrorKind::WouldBlock => true,
        Err(e) => panic!("HARNESS: look into the socket: {e}"),
    }
}

/// Whether the messages that wait in `source` wake its reader. `socket` is the source's own.
async fn wakes(source: &mut Source, socket: &Socket) -> bool {
    let mut wait = pin!(source.changed());
    poll_fn(|context| match wait.as_mut().poll(context) {
        Poll::Ready(outcome) => {
            outcome.expect("the wait");
            Poll::Ready(true)
        }
        Poll::Pending if is_empty(socket) => Poll::Ready(false),
        Poll::Pending => Poll::Pending,
    })
    .await
}

#[skuld::test]
fn only_a_changed_route_or_interface_is_a_change() {
    for (kind, change) in [
        (libc::RTM_IFINFO, true),
        (libc::RTM_ADD, true),
        (libc::RTM_DELETE, true),
        (libc::RTM_CHANGE, true),
        (RTM_REDIRECT, true),
        (libc::RTM_NEWADDR, false),
        (libc::RTM_DELADDR, false),
        (libc::RTM_GET, false),
        (libc::RTM_MISS, false),
        (0xff, false),
    ] {
        assert_eq!(is_change(kind), change, "message type {kind:#x}");
    }
}

#[skuld::test]
fn a_wake_answers_every_message_that_waits() {
    with_source(|mut source, kernel, socket| async move {
        for kind in [libc::RTM_GET, libc::RTM_ADD, libc::RTM_GET, libc::RTM_DELETE] {
            kernel.send(&message(kind)).expect("HARNESS: send");
        }
        assert!(wakes(&mut source, &socket).await, "two changes woke nobody");
        assert!(is_empty(&socket), "a message is left for a second wake");
    });
}

#[skuld::test]
fn a_read_of_the_routes_wakes_nobody() {
    with_source(|mut source, kernel, socket| async move {
        kernel.send(&message(libc::RTM_GET)).expect("HARNESS: send");
        assert!(!wakes(&mut source, &socket).await, "an RTM_GET woke the reader");
    });
}
