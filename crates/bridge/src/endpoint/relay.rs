//! The relay between a TCP flow and the connection an endpoint opened for it.

use std::io;
use std::pin::pin;

use tokio::io::{copy, split, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tun_engine::TcpFlow;

/// When the upstream is told that the app has finished sending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EndForwarding {
    Always,
    /// Not if the app finishes without having sent a byte.
    AfterFirstByte,
    Never,
}

impl EndForwarding {
    fn applies_after(self, sent: u64) -> bool {
        match self {
            Self::Always => true,
            Self::AfterFirstByte => sent > 0,
            Self::Never => false,
        }
    }
}

/// Copy both ways until both sides have ended or the app's connection is gone, whichever comes first. What the app sent
/// before it went away is passed on first, however long the upstream takes to accept it.
pub(super) async fn relay<U>(flow: &mut TcpFlow, upstream: U, end_forwarding: EndForwarding) -> io::Result<()>
where
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (from_server, mut to_server) = split(upstream);
    // Outside the futures below, so that dropping one of them loses no byte of the answer.
    let mut from_server = BufReader::new(from_server);

    {
        // Bytes a `peek` left inside `flow` are read first.
        let (mut from_app, mut to_app) = split(&mut *flow);
        let mut request = pin!(async {
            let sent = copy(&mut from_app, &mut to_server).await?;
            if end_forwarding.applies_after(sent) {
                to_server.shutdown().await?;
            }
            io::Result::Ok(())
        });
        let mut answer = pin!(async {
            loop {
                let chunk = from_server.fill_buf().await?;
                let Some(written) = write_answer(&mut to_app, chunk).await? else {
                    return io::Result::Ok(());
                };
                from_server.consume(written);
            }
        });
        tokio::select! {
            sent = &mut request => sent?,
            ended = &mut answer => {
                ended?;
                return request.await;
            }
        }
    }

    // The app has finished sending. It may still wait for the answer, or be gone.
    loop {
        let chunk = tokio::select! {
            chunk = from_server.fill_buf() => chunk?,
            () = flow.client_gone() => return Ok(()),
        };
        let Some(written) = write_answer(flow, chunk).await? else {
            return Ok(());
        };
        from_server.consume(written);
    }
}

/// Write a chunk of the answer to the app, or end the app's side if the chunk is empty, which is the answer's end.
/// Returns how much was written, or `None` when there is no more to write: the answer has ended, or the app is gone.
async fn write_answer(to_app: &mut (impl AsyncWrite + Unpin), chunk: &[u8]) -> io::Result<Option<usize>> {
    if chunk.is_empty() {
        to_app.shutdown().await?;
        return Ok(None);
    }
    // A flow refuses a write only when the client's connection is gone.
    Ok(to_app.write(chunk).await.ok())
}

#[cfg(test)]
#[path = "relay_tests.rs"]
mod relay_tests;
