//! Serving a TCP flow over the connection an endpoint opens for it.

use std::future::{pending, poll_fn, Future};
use std::io;
use std::pin::pin;
use std::task::Poll;

use tokio::io::{copy, copy_buf, sink, split, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::task::unconstrained;
use tun_engine::{ClientEnd, TcpFlow};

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

/// Open the upstream with `connect` and copy both ways until both sides have ended or the app's connection is gone.
///
/// What happens to the bytes of an app that is gone depends on how it ended:
/// - [`ClientEnd::Finished`]: all of them are passed on, however long the upstream takes to accept them. The answer is
///   read and discarded meanwhile.
/// - [`ClientEnd::Reset`]: the upstream gets what it takes at once. If it does not take all of them, the rest is dropped and
///   the error is `ConnectionReset`.
///
/// If the upstream takes no more of the request, the app still gets the answer. The error is returned once the answer has
/// ended or the app is gone.
///
/// An app that goes while `connect` still runs stops it, unless some of its bytes are still to be passed on. Then only
/// `connect`'s own failure, such as the system's connect timeout, ends it early.
pub(super) async fn serve<U>(
    flow: &mut TcpFlow,
    connect: impl Future<Output = io::Result<U>>,
    end_forwarding: EndForwarding,
) -> io::Result<()>
where
    U: AsyncRead + AsyncWrite + Unpin,
{
    let gone_without_a_word = async {
        flow.client_end().await;
        if flow.has_unread() {
            pending::<()>().await;
        }
    };
    let upstream = tokio::select! {
        biased;
        () = gone_without_a_word => return Ok(()),
        upstream = connect => upstream?,
    };
    relay(flow, upstream, end_forwarding).await
}

async fn relay<U>(flow: &mut TcpFlow, upstream: U, end_forwarding: EndForwarding) -> io::Result<()>
where
    U: AsyncRead + AsyncWrite + Unpin,
{
    let mut client_end = pin!(flow.client_end());
    // Bytes a `peek` left inside `flow` are read first.
    let (mut from_app, mut to_app) = split(flow);
    let (from_server, mut to_server) = split(upstream);
    let mut from_server = BufReader::new(from_server);

    // A failure hands `from_app` back.
    let mut request = pin!(async move {
        let forwarded = async {
            let sent = copy(&mut from_app, &mut to_server).await?;
            if end_forwarding.applies_after(sent) {
                to_server.shutdown().await?;
            }
            io::Result::Ok(())
        }
        .await;
        forwarded.map_err(|error| (error, from_app))
    });
    let mut request_done = false;

    let end = {
        let mut answer = pin!(async {
            loop {
                let chunk = from_server.fill_buf().await?;
                if chunk.is_empty() {
                    return to_app.shutdown().await;
                }
                match to_app.write(chunk).await {
                    Ok(written) => from_server.consume(written),
                    // A flow refuses a write only once its client is gone, and `client_end` says how.
                    Err(_) => pending().await,
                }
            }
        });
        let mut answer_done = false;
        loop {
            tokio::select! {
                biased;
                end = &mut client_end => break end,
                sent = &mut request, if !request_done => {
                    if let Err((error, mut from_app)) = sent {
                        // The app's own end arrives only behind the rest of its request.
                        let discard = async {
                            let _ = copy(&mut from_app, &mut sink()).await;
                            pending::<()>().await
                        };
                        if !answer_done {
                            tokio::select! {
                                biased;
                                _ = &mut client_end => {}
                                _ = &mut answer => {}
                                () = discard => {}
                            }
                        }
                        return Err(error);
                    }
                    request_done = true;
                }
                answered = &mut answer, if !answer_done => {
                    answered?;
                    answer_done = true;
                }
            }
            if request_done && answer_done {
                return Ok(());
            }
        }
    };

    if request_done {
        return Ok(());
    }
    match end {
        ClientEnd::Finished => {
            // A server that writes before it reads needs its answer taken, or neither side moves.
            let discard = async {
                copy_buf(&mut from_server, &mut sink()).await?;
                pending().await
            };
            tokio::select! {
                biased;
                sent = request => sent.map_err(|(error, _)| error),
                failed = discard => failed,
            }
        }
        ClientEnd::Reset => {
            // Outside the task's budget, so that only the upstream decides how much it takes.
            let mut request = pin!(unconstrained(request));
            match poll_fn(|cx| Poll::Ready(request.as_mut().poll(cx))).await {
                Poll::Ready(sent) => sent.map_err(|(error, _)| error),
                Poll::Pending => Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "the app reset its connection before the upstream had taken everything it sent",
                )),
            }
        }
    }
}

#[cfg(test)]
#[path = "relay_tests.rs"]
mod relay_tests;
