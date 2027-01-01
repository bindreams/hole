//! A DoH resolver whose every answer is that the name has no record of the kind asked for.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use crate::certs::TestCerts;

/// Start the resolver on a loopback port, with `certs`, which must name `127.0.0.1`.
pub async fn start_doh_without_records(certs: &TestCerts) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let chain = vec![CertificateDer::from_pem_file(&certs.cert_path).expect("read the test certificate")];
    let key = PrivateKeyDer::from_pem_file(&certs.key_path).expect("read the test key");
    let config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("the test certificate matches its key");
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind the resolver");
    let addr = listener.local_addr().expect("the resolver's address");
    let task = tokio::spawn(async move {
        loop {
            let (conn, _) = listener.accept().await.expect("accept a resolver connection");
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Err(e) = answer(conn, acceptor).await {
                    tracing::warn!(error = %e, "test resolver: a connection failed");
                }
            });
        }
    });
    (addr, task)
}

/// Answer one DNS query, POSTed as RFC 8484 has it, and close.
async fn answer(conn: TcpStream, acceptor: TlsAcceptor) -> std::io::Result<()> {
    let mut conn = acceptor.accept(conn).await?;
    let mut request = Vec::new();
    let mut message = loop {
        if conn.read_buf(&mut request).await? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        if let Some(body) = body(&request) {
            break body.to_vec();
        }
    };
    // The query with the response bit set answers that nothing is there: no error, no record.
    message[2] |= 0x80;
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        message.len()
    );
    conn.write_all(head.as_bytes()).await?;
    conn.write_all(&message).await?;
    conn.shutdown().await
}

/// The body of an HTTP/1.1 `request`, once all of it is there.
fn body(request: &[u8]) -> Option<&[u8]> {
    let end = request.windows(4).position(|w| w == b"\r\n\r\n")?;
    let length: usize = std::str::from_utf8(&request[..end])
        .expect("an ASCII request head")
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| value.trim().parse().expect("a numeric Content-Length"))
        .expect("a DNS query has a Content-Length");
    request[end + 4..].get(..length)
}
