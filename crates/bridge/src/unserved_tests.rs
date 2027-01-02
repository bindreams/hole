use std::collections::VecDeque;
use std::task::Waker;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::*;
use crate::socket::LocalListener;

/// What one look finds.
#[derive(Debug, Clone, Copy)]
enum Look {
    Fails,
    Nobody,
    Runs(u8),
    /// Or it ends while it is waited for.
    HasEnded(u8),
    /// Its end cannot be waited for.
    Unwatched(u8),
}

/// The looks the test states, then one that never answers.
struct Stated<'a>(&'a mut VecDeque<Look>);

impl Bridges for Stated<'_> {
    type Id = u8;
    type End = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

    async fn running(&mut self) -> io::Result<Option<(u8, Self::End)>> {
        let Some(look) = self.0.pop_front() else {
            return std::future::pending().await;
        };
        let (id, end): (u8, Self::End) = match look {
            Look::Fails => return Err(io::Error::other("stated")),
            Look::Nobody => return Ok(None),
            Look::Runs(id) => (id, Box::pin(std::future::pending())),
            Look::HasEnded(id) => (id, Box::pin(std::future::ready(Ok(())))),
            Look::Unwatched(id) => (id, Box::pin(std::future::ready(Err(io::Error::other("stated"))))),
        };
        Ok(Some((id, end)))
    }

    async fn pause(&mut self) {}
}

#[skuld::test]
fn a_request_is_given_up_once_a_bridge_that_started_after_it_has_ended() {
    use Look::*;
    let (waits, given_up) = (Poll::Pending, Poll::Ready(()));
    let rows: [(&[Look], Poll<()>); 13] = [
        (&[Nobody, Nobody], waits),
        (&[Nobody, Runs(1)], waits),
        (&[Nobody, HasEnded(1)], given_up),
        (&[Nobody, Nobody, HasEnded(1)], given_up),
        // It may have run when the request was sent.
        (&[HasEnded(1)], waits),
        // Found again before the system has forgotten it.
        (&[HasEnded(1), HasEnded(1), Nobody], waits),
        (&[HasEnded(1), HasEnded(2)], given_up),
        (&[HasEnded(1), Nobody, HasEnded(2)], given_up),
        (&[HasEnded(1), Runs(2)], waits),
        // A failed look does not tell who ran.
        (&[Fails, HasEnded(1)], waits),
        (&[Fails, HasEnded(1), Fails, HasEnded(2)], given_up),
        (&[Nobody, Unwatched(1)], waits),
        (&[Nobody, Unwatched(1), HasEnded(1)], given_up),
    ];
    for (looks, expected) in rows {
        let mut stated = looks.iter().copied().collect();
        let ended = Box::pin(no_bridge_serves(Stated(&mut stated)))
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        assert_eq!(ended, expected, "{looks:?}");
        assert!(stated.is_empty(), "{looks:?}: {stated:?} was not looked at");
    }
}

/// Both ends of a connection. The runtime has told the client's end that there is nothing to read.
async fn connection(folder: &std::path::Path) -> (LocalStream, LocalStream) {
    let path = folder.join("s");
    let listener = LocalListener::bind(&path).unwrap();
    let mut client = LocalStream::connect(&path).await.unwrap();
    let mut bridge = listener.accept().await.unwrap();
    bridge.write_all(b"0").await.unwrap();
    assert_eq!(client.read_u8().await.unwrap(), b'0');
    assert!(read_once(&mut client).is_none(), "nothing more was written");
    (client, bridge)
}

/// What one read gives without waiting, if anything.
fn read_once(stream: &mut (impl AsyncRead + Unpin)) -> Option<io::Result<Vec<u8>>> {
    let mut bytes = [0; 16];
    let mut buf = ReadBuf::new(&mut bytes);
    match Pin::new(stream).poll_read(&mut Context::from_waker(Waker::noop()), &mut buf) {
        Poll::Pending => None,
        Poll::Ready(read) => Some(read.map(|()| buf.filled().to_vec())),
    }
}

/// A bridge answers a Stop and ends at once. Its end can be known here before its answer is.
#[skuld::test]
async fn an_answer_that_is_there_is_read_although_its_bridge_has_ended() {
    let folder = tempfile::tempdir().unwrap();
    let (client, mut bridge) = connection(folder.path()).await;
    // Ready at once, so the runtime does not get to look at the client's end.
    bridge.write_all(b"answer").await.unwrap();

    let mut client = WatchedStream::new(client, Some(Box::pin(std::future::ready(()))));

    assert_eq!(read_once(&mut client).unwrap().unwrap(), b"answer");
    assert!(read_once(&mut client).is_none(), "the bridge has the connection");
}

#[skuld::test]
async fn a_connection_that_no_bridge_serves_fails() {
    let folder = tempfile::tempdir().unwrap();
    let (client, _bridge) = connection(folder.path()).await;

    let mut client = WatchedStream::new(client, Some(Box::pin(std::future::ready(()))));

    let failed = read_once(&mut client).unwrap().unwrap_err();
    assert!(failed.get_ref().unwrap().is::<NotServed>(), "{failed:?}");
}
