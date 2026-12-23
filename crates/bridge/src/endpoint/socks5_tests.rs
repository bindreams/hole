use std::net::Ipv4Addr;
use std::pin::pin;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Semaphore};
use tun_engine::ClientEnd;

use super::super::test_support::{answer, REQUEST};
use super::*;
use crate::test_support::socks5_dns_upstream::accept_connect;

/// Where the app's connections go.
const DST: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 80);

/// An endpoint that holds an app's end back, and its SOCKS5 server.
async fn holding_endpoint() -> (Socks5Endpoint, TcpListener) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let endpoint = Socks5Endpoint::new(addr, Some("test-plugin".into()), true, HalfClose::Lost);
    (endpoint, listener)
}

/// Accept the CONNECT and the request that follows it.
async fn accept_request(listener: &TcpListener) -> TcpStream {
    let (mut stream, _) = listener.accept().await.unwrap();
    accept_connect(&mut stream).await.unwrap();
    let mut request = [0u8; REQUEST.len()];
    stream.read_exact(&mut request).await.unwrap();
    assert_eq!(request, REQUEST);
    stream
}

#[skuld::test]
async fn an_app_that_finished_sending_gets_its_answer_from_a_socks5_server() {
    let (endpoint, listener) = holding_endpoint().await;
    let server = tokio::spawn(async move {
        accept_request(&listener).await.write_all(&answer()).await.unwrap();
    });

    let (mut flow, mut client) = TcpFlow::new(Arc::new(Semaphore::new(1)));
    client.try_send(REQUEST.to_vec()).unwrap();
    client.finish_sending();
    endpoint.serve_tcp(&mut flow, DST).await.unwrap();
    server.await.unwrap();

    // The flow holds the whole answer.
    let mut received = Vec::new();
    while let Ok(chunk) = client.try_recv() {
        received.extend(chunk);
    }
    assert!(received == answer(), "{} bytes, or altered", received.len());
}

/// The server never answers. It sees no end while the app may still wait, and the connection goes with the app.
#[skuld::test]
async fn a_silent_socks5_server_sees_an_end_only_once_the_app_is_gone() {
    let (endpoint, listener) = holding_endpoint().await;
    let (mut flow, mut client) = TcpFlow::new(Arc::new(Semaphore::new(1)));
    client.try_send(REQUEST.to_vec()).unwrap();
    client.finish_sending();

    let (request_arrived, app_may_go) = oneshot::channel();
    let mut server = pin!(async {
        let mut stream = accept_request(&listener).await;
        request_arrived.send(()).unwrap();
        stream.read(&mut [0; 1]).await
    });
    let mut serve = pin!(async {
        let app = async {
            app_may_go.await.unwrap();
            // Every byte the relay has to pass on is at the server.
            client.end(ClientEnd::Finished, vec![]);
            std::future::pending::<()>().await
        };
        tokio::select! {
            served = endpoint.serve_tcp(&mut flow, DST) => served,
            () = app => unreachable!(),
        }
    });
    tokio::select! {
        biased;
        served = &mut serve => served.unwrap(),
        seen = &mut server => panic!("the server saw the end before `serve_tcp` returned: {seen:?}"),
    }
    assert_eq!(server.await.unwrap(), 0, "then the server's side is closed too");
}
