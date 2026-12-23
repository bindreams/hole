//! The relay between a TCP flow and the connection an endpoint opened for it.

use std::future::{poll_fn, Future as _};
use std::io;
use std::ops::ControlFlow;
use std::pin::pin;
use std::task::Poll;

use tokio::io::{copy, split, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::task::unconstrained;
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

/// Why the app gets no more of the answer.
enum AnswerEnd {
    Complete,
    AppGone,
}

/// Copy both ways until both sides have ended or the app's connection is gone, whichever comes first.
///
/// What the app sent before it went away is still passed on, however long the upstream takes to accept it, as long as the
/// upstream sends no answer. An answer that finds the app gone ends the relay at once: what the upstream has no room for
/// is dropped.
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
                match write_answer(&mut to_app, chunk).await? {
                    ControlFlow::Continue(written) => from_server.consume(written),
                    ControlFlow::Break(end) => return io::Result::Ok(end),
                }
            }
        });
        tokio::select! {
            sent = &mut request => sent?,
            end = &mut answer => return match end? {
                AnswerEnd::Complete => request.await,
                AnswerEnd::AppGone => {
                    // One last turn, outside the task's budget: the upstream gets what it has room for.
                    let mut last_turn = pin!(unconstrained(request));
                    let _ = poll_fn(|cx| Poll::Ready(last_turn.as_mut().poll(cx))).await;
                    Ok(())
                }
            },
        }
    }

    // The app has finished sending. It may still wait for the answer, or be gone.
    loop {
        let chunk = tokio::select! {
            chunk = from_server.fill_buf() => chunk?,
            () = flow.client_gone() => return Ok(()),
        };
        match write_answer(flow, chunk).await? {
            ControlFlow::Continue(written) => from_server.consume(written),
            // The request has been passed on, so nothing is left to do.
            ControlFlow::Break(_) => return Ok(()),
        }
    }
}

/// Write a chunk of the answer to the app, or end the app's side if the chunk is empty, which is the answer's end.
/// Continues with how much was written, or breaks with why there is no more to write.
async fn write_answer(
    to_app: &mut (impl AsyncWrite + Unpin),
    chunk: &[u8],
) -> io::Result<ControlFlow<AnswerEnd, usize>> {
    if chunk.is_empty() {
        to_app.shutdown().await?;
        return Ok(ControlFlow::Break(AnswerEnd::Complete));
    }
    // A flow refuses a write only when the client's connection is gone.
    Ok(match to_app.write(chunk).await {
        Ok(written) => ControlFlow::Continue(written),
        Err(_) => ControlFlow::Break(AnswerEnd::AppGone),
    })
}

#[cfg(test)]
#[path = "relay_tests.rs"]
mod relay_tests;
