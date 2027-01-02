//! What both endpoints that carry TCP do while the upstream is still being connected.

use std::net::Ipv4Addr;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;

use futures::poll;
use hole_common::plugin::HalfClose;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tun_engine::gateway::BypassUpstream;
use tun_engine::ClientEnd;

use super::test_support::REQUEST;
use super::*;

fn loopback_index() -> u32 {
    default_net::get_interfaces()
        .iter()
        .find(|interface| interface.is_loopback())
        .expect("every host holds loopback")
        .index
}

/// Both endpoints, dialling a listener that never answers.
///
/// The tests poll `serve_tcp` by hand and never return to the runtime in between, so the runtime cannot report a connect
/// as made either: to the endpoint it is unfinished for as long as the test lasts.
struct Unanswered {
    listener: TcpListener,
    endpoints: [Box<dyn Endpoint>; 2],
}

impl Unanswered {
    async fn new() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let upstream = BypassUpstream {
            ipv4_index: Some(loopback_index()),
            ipv6_index: None,
        };
        Self {
            listener,
            endpoints: [
                Box::new(Socks5Endpoint::new(addr, None, true, HalfClose::Carried)),
                Box::new(InterfaceEndpoint::new(upstream)),
            ],
        }
    }

    fn addr(&self) -> SocketAddr {
        self.listener.local_addr().unwrap()
    }
}

#[skuld::test]
async fn an_app_that_goes_without_having_sent_a_byte_stops_the_connect() {
    let unanswered = Unanswered::new().await;
    for endpoint in &unanswered.endpoints {
        for end in [ClientEnd::Reset, ClientEnd::Finished] {
            let (mut flow, client) = TcpFlow::new(Arc::new(Semaphore::new(1)));
            let mut serve = pin!(endpoint.serve_tcp(&mut flow, unanswered.addr()));
            assert!(poll!(serve.as_mut()).is_pending(), "{} is connecting", endpoint.name());

            client.end(end, vec![]);
            let served = poll!(serve.as_mut());
            assert!(
                matches!(served, Poll::Ready(Ok(()))),
                "{}, {end:?}: {served:?}",
                endpoint.name()
            );
        }
    }
}

#[skuld::test]
async fn an_app_that_goes_after_its_request_keeps_the_connect() {
    let unanswered = Unanswered::new().await;
    for endpoint in &unanswered.endpoints {
        for end in [ClientEnd::Reset, ClientEnd::Finished] {
            let (mut flow, client) = TcpFlow::new(Arc::new(Semaphore::new(1)));
            client.try_send(REQUEST.to_vec()).unwrap();
            let mut serve = pin!(endpoint.serve_tcp(&mut flow, unanswered.addr()));
            assert!(poll!(serve.as_mut()).is_pending(), "{} is connecting", endpoint.name());

            client.end(end, vec![]);
            let served = poll!(serve.as_mut());
            assert!(served.is_pending(), "{}, {end:?}: {served:?}", endpoint.name());
        }
    }
}

#[skuld::test]
async fn an_app_that_only_finished_sending_keeps_the_connect() {
    let unanswered = Unanswered::new().await;
    for endpoint in &unanswered.endpoints {
        let (mut flow, mut client) = TcpFlow::new(Arc::new(Semaphore::new(1)));
        client.finish_sending();
        let mut serve = pin!(endpoint.serve_tcp(&mut flow, unanswered.addr()));
        for _ in 0..2 {
            let served = poll!(serve.as_mut());
            assert!(served.is_pending(), "{}: {served:?}", endpoint.name());
        }
    }
}
