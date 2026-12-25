//! A socket pair stands for the kernel, which cannot be made to send a chosen message; and what the source does with
//! each kind of message.

use std::cell::RefCell;
use std::io::ErrorKind;
use std::mem::{offset_of, size_of, MaybeUninit};
use std::os::unix::net::UnixDatagram;

use tun::AbstractDevice;

use super::*;
use crate::net_change::net_change_tests::{block_on, wakes};
use crate::net_change::NetChanges;
use crate::test_utils::open_test_tun;
use crate::test_utils::test_tun::RemoveAdapter;

pub(in crate::net_change) struct Kernel {
    sender: UnixDatagram,
    /// A second handle on the source's socket.
    receiver: Socket,
}

/// Needs a Tokio runtime.
pub(in crate::net_change) fn source() -> (Source, Kernel) {
    let (sender, receiver) = UnixDatagram::pair().expect("HARNESS: a socket pair");
    let receiver = Socket::from(receiver);
    let source = Source::over(receiver.try_clone().expect("HARNESS: a second handle")).expect("the source");
    (source, Kernel { sender, receiver })
}

impl Kernel {
    pub(in crate::net_change) fn change(&self) {
        self.send(libc::RTM_ADD, size_of::<libc::rt_msghdr>());
    }

    /// Whether the source has taken every message.
    pub(in crate::net_change) fn is_heard(&self) -> bool {
        let flags = libc::MSG_PEEK | libc::MSG_DONTWAIT;
        match self.receiver.recv_with_flags(&mut [MaybeUninit::uninit()], flags) {
            Ok(_) => false,
            Err(e) if e.kind() == ErrorKind::WouldBlock => true,
            Err(e) => panic!("HARNESS: look into the socket: {e}"),
        }
    }

    /// Sends a message of this type and length, with nothing else in it.
    fn send(&self, kind: c_int, len: usize) {
        let mut message = vec![0; len];
        message[offset_of!(libc::rt_msghdr, rtm_type)] = u8::try_from(kind).expect("a message type is one byte");
        self.sender.send(&message).expect("HARNESS: send");
    }
}

#[skuld::test]
fn only_a_changed_route_or_interface_wakes_the_reader() {
    const ROUTE: usize = size_of::<libc::rt_msghdr>();
    const LINK: usize = size_of::<libc::if_msghdr>();
    block_on(async {
        for (kind, len, change) in [
            (libc::RTM_IFINFO, LINK, true),
            (libc::RTM_ADD, ROUTE, true),
            (libc::RTM_DELETE, ROUTE, true),
            (libc::RTM_CHANGE, ROUTE, true),
            // `RTM_REDIRECT` in `<net/route.h>`.
            (0x6, ROUTE, true),
            (libc::RTM_NEWADDR, ROUTE, false),
            (libc::RTM_DELADDR, ROUTE, false),
            (libc::RTM_GET, ROUTE, false),
            (libc::RTM_MISS, ROUTE, false),
            (0xff, ROUTE, false),
            // Too short for a header.
            (libc::RTM_ADD, ROUTE - 1, false),
        ] {
            let (source, kernel) = source();
            kernel.send(kind, len);
            let woke = wakes(&mut NetChanges(source), &kernel).await;
            assert_eq!(woke, change, "message type {kind:#x} of {len} bytes");
            assert!(
                kernel.is_heard(),
                "message type {kind:#x} of {len} bytes is still in the socket"
            );
        }
    });
}

/// An interface of the test's own, with a setting whose change the kernel announces: the MTU.
pub(in crate::net_change) struct OwnInterface {
    device: RefCell<tun::AsyncDevice>,
    _adapter: RemoveAdapter,
}

impl OwnInterface {
    pub(in crate::net_change) fn open() -> Self {
        let tun = open_test_tun();
        Self {
            device: RefCell::new(tun.device.into_inner().0),
            _adapter: tun.adapter,
        }
    }

    pub(in crate::net_change) fn setting(&self) -> u16 {
        self.device.borrow().mtu().expect("HARNESS: read the MTU")
    }

    pub(in crate::net_change) fn set(&self, mtu: u16) {
        self.device.borrow_mut().set_mtu(mtu).expect("HARNESS: set the MTU");
    }
}
