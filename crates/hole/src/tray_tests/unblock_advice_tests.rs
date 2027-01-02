//! What the person is told when an Unblock does not lift the block, and what that does to an Exit.

use super::*;
use crate::bridge_connection::bridge_connection_tests::{at, service_answering};
use crate::bridge_state::{NoAnswer, ServiceState};
use crate::setup::BridgeInstallStatus::Running;
use crate::state::state_tests::{noop_hook, nothing_published, serve_router, test_socket_path};
use std::path::Path;
use std::task::Poll;

/// A link to the bridge at `path` whose service manager answers with `probe`, and the folder of the update's marker.
fn link_with_probe(
    path: &Path,
    probe: impl Fn() -> ServiceState + Send + Sync + 'static,
) -> (BridgeLink, tempfile::TempDir) {
    let marker_dir = tempfile::tempdir().unwrap();
    let markers = marker_dir.path().to_path_buf();
    let link = BridgeLink::with_service_log_dir(
        at(path.to_path_buf(), service_answering(probe)),
        markers,
        noop_hook(),
        nothing_published(),
    );
    (link, marker_dir)
}

/// The service can change while the message is read, so no step is left out for the state it is in.
#[skuld::test]
async fn an_unblock_that_reaches_nobody_gives_the_same_steps_whatever_state_the_service_is_in() {
    let services = every_no_answer().into_iter().filter_map(|why| match why {
        NoAnswer::Unreachable(service) => Some(service),
        NoAnswer::NotYet(_) | NoAnswer::NoAccess(_) | NoAnswer::Silent(_) => None,
    });
    let nobody = test_socket_path("unblock-advice-nobody");
    let mut wrong = Vec::new();
    for service in services {
        let (link, _marker_dir) = link_with_probe(&nobody, move || service);
        let told = Mutex::new(Vec::new());
        let tell = |text, _| told.lock().unwrap().push(text);
        unblock_unelevated(&link, std::future::pending::<()>, tell).await;
        let told = told.into_inner().unwrap();
        if told != [unblock_text(UNREACHABLE)] {
            wrong.push(format!("{service:?}: {told:#?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The failure must be recorded with no wait after it: an Exit begun in such a wait would quit the app before the person is
/// told. So the Exit is begun at each wait of the Unblock in turn.
#[skuld::test]
async fn an_exit_begun_while_an_unblock_is_failing_is_given_up_and_told() {
    let path = test_socket_path("unblock-advice-exit");
    // No answer to an Unblock looks like this.
    let garbled = axum::routing::post(|| async { axum::http::StatusCode::IM_A_TEAPOT });
    let route = hole_common::protocol::ROUTE_UNBLOCK;
    let _bridge = serve_router(&path, axum::Router::new().route(route, garbled)).await;
    for wait in 1.. {
        let Some((ended, told)) = exit_at_wait(&path, wait).await else {
            assert!(wait > 1, "the Unblock never waited");
            break;
        };
        assert_eq!(
            (ended, told),
            ("given up", vec![unblock_text(UNREACHABLE)]),
            "wait {wait}"
        );
    }
}

/// An Unblock against the bridge at `path`, with an Exit begun as the Unblock waits for the `wait`th time. Returns how the
/// Exit ended and what the person was told, or `None` if the Unblock waits less often.
async fn exit_at_wait(path: &Path, wait: usize) -> Option<(&'static str, Vec<String>)> {
    // The service manager, if asked, answers only once the Exit has begun.
    let (release, held) = std::sync::mpsc::channel::<()>();
    let held = Mutex::new(held);
    let (link, _marker_dir) = link_with_probe(path, move || {
        let _ = held.lock().unwrap().recv();
        ServiceState::Managed(Running)
    });
    let told = Mutex::new(Vec::new());
    let tell = |text, _| told.lock().unwrap().push(text);
    let click = unblock_unelevated(&link, std::future::pending::<()>, tell);
    tokio::pin!(click);
    let mut waits = 0;
    let mut release = Some(release);
    let begun = std::future::poll_fn(|cx| {
        if std::future::Future::poll(click.as_mut(), cx).is_ready() {
            return Poll::Ready(false);
        }
        waits += 1;
        if waits < wait {
            return Poll::Pending;
        }
        link.asks().begin_exit(|| {}).unwrap();
        release.take();
        Poll::Ready(true)
    });
    if !begun.await {
        return None;
    }
    click.await;
    let ended = link.asks().exit_ended(async || true, || "given up", || "goes").await.0;
    let told = told.lock().unwrap().clone();
    Some((ended, told))
}
