//! An HTTP and an NTP exchange with a host on the internet, for the tests that ask whether a socket reaches one.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// Cloudflare's resolver, answering plain HTTP.
pub const HTTP_TARGET: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 80);

const HTTP_REQUEST: &[u8] = b"HEAD / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n";

const HTTP_REPLY_START: &[u8] = b"HTTP/1.1 ";

/// `time.cloudflare.com`.
pub const NTP_TARGET: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(162, 159, 200, 1)), 123);

/// An NTP request: version 4, mode 3 (client), the rest zero.
pub const NTP_REQUEST: [u8; 48] = {
    let mut request = [0; 48];
    request[0] = 0x23;
    request
};

const NTP_RESEND_EVERY: Duration = Duration::from_secs(1);

/// The external-event exception: a remote host's answer, which may never come.
const REPLY_BOUND: Duration = Duration::from_secs(60);

/// Send a `HEAD` over `stream` and read the start of the reply, which must be an HTTP/1.1 status line.
pub async fn http_exchange(mut stream: TcpStream) -> io::Result<()> {
    stream.write_all(HTTP_REQUEST).await?;
    let mut reply = Vec::new();
    let read = async {
        let mut chunk = [0; 512];
        while reply.len() < HTTP_REPLY_START.len() {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            reply.extend_from_slice(&chunk[..n]);
        }
        io::Result::Ok(())
    };
    tokio::time::timeout(REPLY_BOUND, read)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("no HTTP reply within {REPLY_BOUND:?}")))??;
    if !reply.starts_with(HTTP_REPLY_START) {
        return Err(io::Error::other(format!(
            "the reply is not an HTTP/1.1 status line: {:?}",
            String::from_utf8_lossy(&reply)
        )));
    }
    Ok(())
}

/// Send [`NTP_REQUEST`] from `socket` to `target` until a server reply comes back from it.
///
/// The first send's error is returned as it is. The request is sent again every second, so a lost datagram is not a
/// failure; only [`REPLY_BOUND`] without a reply is.
pub async fn ntp_exchange(socket: &UdpSocket, target: SocketAddr) -> io::Result<()> {
    socket.send_to(&NTP_REQUEST, target).await?;
    let mut resend = tokio::time::interval_at(tokio::time::Instant::now() + NTP_RESEND_EVERY, NTP_RESEND_EVERY);
    let replied = async {
        let mut buf = [0; 512];
        loop {
            tokio::select! {
                received = socket.recv_from(&mut buf) => {
                    let (n, from) = received?;
                    if from != target {
                        continue;
                    }
                    // Mode 4 is a server reply.
                    if n < NTP_REQUEST.len() || buf[0] & 0x07 != 4 {
                        return Err(io::Error::other(format!("not an NTP server reply: {:02x?}", &buf[..n])));
                    }
                    return Ok(());
                }
                _ = resend.tick() => {
                    socket.send_to(&NTP_REQUEST, target).await?;
                }
            }
        }
    };
    tokio::time::timeout(REPLY_BOUND, replied).await.map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("no NTP reply from {target} within {REPLY_BOUND:?}"),
        )
    })?
}
