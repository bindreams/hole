use std::net::Ipv4Addr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use super::*;
use crate::test_support::socks5_dns_upstream::accept_connect;

const REQUEST: &[u8] = b"request";

/// Longer than one read of the relay.
fn answer() -> Vec<u8> {
    (0..100_000u32).map(|i| (i % 251) as u8).collect()
}

#[skuld::test]
async fn an_app_that_finished_sending_gets_its_answer_from_a_socks5_server() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let endpoint = Socks5Endpoint::new(listener.local_addr().unwrap(), Some("test-plugin".into()), true, false);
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
