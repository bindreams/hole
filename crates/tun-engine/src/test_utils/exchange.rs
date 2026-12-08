//! An HTTP and a QUIC exchange with a host on the internet, for the tests that ask whether a socket reaches one.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// Cloudflare's resolver, answering plain HTTP.
pub const HTTP_TARGET: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 80);

const HTTP_REQUEST: &[u8] = b"HEAD / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n";

const HTTP_REPLY_START: &[u8] = b"HTTP/1.1 ";

/// Google Public DNS, answering QUIC: the installed lane's `UDP_TARGET` (`tests/installed/connect_journey.py`).
pub const QUIC_TARGET: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)), 443);

/// A reserved version (RFC 9000 section 15, `0x?a?a?a?a`), so that no server speaks it.
const RESERVED_VERSION: u32 = 0x1A2A3A4A;

/// A server answers with Version Negotiation only a datagram of at least 1200 bytes; the installed lane's `UDP_SIZE`.
const QUIC_PACKET_SIZE: usize = 1237;

const CONNECTION_ID_LENGTH: usize = 8;

const RESEND_EVERY: Duration = Duration::from_secs(1);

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

/// A QUIC long-header packet with [`RESERVED_VERSION`] and random connection IDs, zero-padded to
/// [`QUIC_PACKET_SIZE`] bytes: the packet `tests/installed/quic_version_negotiation_probe.py` sends.
pub struct QuicProbe {
    dcid: [u8; CONNECTION_ID_LENGTH],
    scid: [u8; CONNECTION_ID_LENGTH],
}

impl QuicProbe {
    pub fn new() -> Self {
        use rand::RngExt;
        let mut rng = rand::rng();
        Self {
            dcid: rng.random(),
            scid: rng.random(),
        }
    }

    pub fn packet(&self) -> Vec<u8> {
        let mut packet = vec![0xC0];
        packet.extend_from_slice(&RESERVED_VERSION.to_be_bytes());
        packet.push(CONNECTION_ID_LENGTH as u8);
        packet.extend_from_slice(&self.dcid);
        packet.push(CONNECTION_ID_LENGTH as u8);
        packet.extend_from_slice(&self.scid);
        packet.resize(QUIC_PACKET_SIZE, 0);
        packet
    }

    /// Whether `reply` is Version Negotiation for this packet: a long header, version 0, and this packet's connection
    /// IDs swapped (RFC 9000 section 17.2.1).
    fn answered_by(&self, reply: &[u8]) -> bool {
        let mut fields = vec![0, 0, 0, 0, CONNECTION_ID_LENGTH as u8];
        fields.extend_from_slice(&self.scid);
        fields.push(CONNECTION_ID_LENGTH as u8);
        fields.extend_from_slice(&self.dcid);
        reply.first().is_some_and(|flags| flags & 0x80 != 0) && reply[1..].starts_with(&fields)
    }
}

impl Default for QuicProbe {
    fn default() -> Self {
        Self::new()
    }
}

/// Send a [`QuicProbe`] from `socket` to `target` until a reply comes back from it, which must be Version Negotiation
/// for the probe.
///
/// The first send's error is returned as it is. The same packet is sent again every second, so a lost datagram is not
/// a failure, nor is a later socket error (Windows reports an ICMP error to the next receive): only [`REPLY_BOUND`]
/// without a reply is, and its error names the last socket error seen.
pub async fn quic_exchange(socket: &UdpSocket, target: SocketAddr) -> io::Result<()> {
    let probe = QuicProbe::new();
    let packet = probe.packet();
    socket.send_to(&packet, target).await?;
    let mut resend = tokio::time::interval_at(tokio::time::Instant::now() + RESEND_EVERY, RESEND_EVERY);
    let mut last_error = None;
    let replied = async {
        let mut buf = [0; 2048];
        // Off after a receive error until the next send, so an error that returns at once is not a busy loop.
        let mut receiving = true;
        loop {
            tokio::select! {
                received = socket.recv_from(&mut buf), if receiving => match received {
                    Ok((n, from)) if from == target => {
                        if probe.answered_by(&buf[..n]) {
                            return Ok(());
                        }
                        return Err(io::Error::other(format!(
                            "the reply is not Version Negotiation for the packet sent: {:02x?}",
                            &buf[..n]
                        )));
                    }
                    Ok(_) => {}
                    Err(e) => {
                        last_error = Some(e);
                        receiving = false;
                    }
                },
                _ = resend.tick() => {
                    receiving = true;
                    if let Err(e) = socket.send_to(&packet, target).await {
                        last_error = Some(e);
                    }
                }
            }
        }
    };
    let outcome = tokio::time::timeout(REPLY_BOUND, replied).await;
    outcome.unwrap_or_else(|_| {
        let last = last_error
            .map(|e| format!("; the last socket error was {e}"))
            .unwrap_or_default();
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("no reply from {target} within {REPLY_BOUND:?}{last}"),
        ))
    })
}
