//! What makes a report old outside the [orders](super::report_orders) of a Status and the requests.

use super::*;

/// The bridge started again between two requests, and the app saw only that the connection it kept had closed.
#[skuld::test]
async fn a_connection_from_before_the_pooled_one_closed_is_not_current() {
    let path = test_socket_path("restarted");
    let _ = std::fs::remove_file(&path);
    let listener = hole_bridge::socket::LocalListener::bind(&path).unwrap();
    let link = test_link(path, noop_hook());
    let serve_first = async { answer_once_and_close(listener.accept().await.unwrap()).await };
    let (first, ()) = tokio::join!(link.send(PlainRequest::Status), serve_first);
    first.unwrap();
    link.cell().commit(ConnectionState::Connected);

    let metrics = || async {
        Json(hole_common::protocol::MetricsResponse {
            bytes_in: 0,
            bytes_out: 0,
            speed_in_bps: 0,
            speed_out_bps: 0,
            uptime_secs: 0,
            filter: None,
        })
    };
    let router = axum::Router::new().route(hole_common::protocol::ROUTE_METRICS, get(metrics));
    let _mock = serve_router_on(listener, router);
    link.send(PlainRequest::Metrics).await.unwrap();

    assert_eq!(
        link.cell().snapshot().bridge,
        BridgeState::Unanswered(NoAnswer::NotYet(ConnectionState::Connected))
    );
}

/// The new bridge answers before the driver of the update dies.
#[skuld::test]
async fn a_connection_lost_in_an_update_that_broke_off_is_told_after_any_answer() {
    let marker_dir = tempfile::tempdir().unwrap();
    marker_in(marker_dir.path());
    let is_dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let dead = Arc::clone(&is_dead);
    let link = BridgeLink::with_service_log_dir_and_liveness(
        test_socket_path("lost-in-update"),
        marker_dir.path().to_path_buf(),
        noop_hook(),
        Arc::new(move |_| match dead.load(Ordering::SeqCst) {
            true => cosca::identity::Liveness::Dead,
            false => cosca::identity::Liveness::Alive,
        }),
        stopped_service(),
        nothing_published(),
    );
    link.cell().commit(ConnectionState::Connected);
    for (kind, outcome) in [
        (ReqKind::Status, Outcome::Transport),
        (ReqKind::Other, Outcome::Metrics),
    ] {
        record_all(&link, None, vec![(kind, outcome.make().await)]).await;
    }
    is_dead.store(true, Ordering::SeqCst);

    let stopped = Ok(status_resp(ConnectionState::Stopped));
    record_all(&link, None, vec![(ReqKind::Status, stopped)]).await;

    assert_eq!(reason(&link.cell().snapshot()), Some(super::super::UPDATE_FAILED));
}

/// launchd takes the connections of a bridge that cannot start after an update. Until the start that fails closes them, the
/// bridge is shown as silent.
#[skuld::test]
async fn an_update_whose_bridge_does_not_start_is_told_as_failed() {
    let marker_dir = tempfile::tempdir().unwrap();
    marker_in(marker_dir.path());
    let link = link_with(
        test_socket_path("does-not-start"),
        marker_dir.path(),
        cosca::identity::Liveness::Dead,
    );
    link.cell().commit(ConnectionState::Connected);
    link.cell().commit_silent();

    record_all(&link, None, vec![(ReqKind::Status, Outcome::Transport.make().await)]).await;

    let shown = link.cell().snapshot();
    assert!(!shown.running());
    assert_eq!(reason(&shown), Some(super::super::UPDATE_FAILED));
}

/// An elevated run sends the Start of an account that the bridge refuses, and the app's own Status is refused meanwhile.
#[skuld::test]
async fn the_answer_to_a_connect_is_newer_than_a_refusal_during_it() {
    for (end, text) in [
        (Outcome::Ack, "Connected"),
        (Outcome::Undecodable, "Checking status..."),
    ] {
        let link = test_link(test_socket_path("refused-meanwhile"), noop_hook());
        let asked = link.asks().ask(Ask::Connect);
        let start = link.begin_elevated_run();
        let refused = vec![(ReqKind::Status, Err(ClientError::PermissionDenied))];
        record_all(&link, None, refused).await;
        // The account is admitted, and the bridge reads its state before it connects.
        record_status(
            &link,
            Ok(status_of(ConnectionState::Stopped, true, CoverPresence::Absent, false)),
        );

        link.start_answered_to_elevated_run(start, &asked, &end.make().await);

        let snap = link.cell().snapshot();
        assert_eq!(
            (snap.bridge.status_text(), snap.block()),
            (text, HostBlock::Untold),
            "{end:?}"
        );
    }
}

/// The app shows "Disconnected" from before the update all along, so only what can be ended changes.
#[skuld::test]
async fn a_connect_that_an_update_cut_off_can_be_ended_until_a_status_says_that_nothing_runs() {
    let link = test_link(test_socket_path("cut-off"), noop_hook());
    let stopped = || Ok(status_of(ConnectionState::Stopped, false, CoverPresence::Absent, false));
    let start = link.begin(ReqKind::Status);
    link.record(ReqKind::Status, start, &stopped(), None);

    let start = link.begin_under(ReqKind::Start, CutoverDecision::Mask);
    link.record(ReqKind::Start, start, &Outcome::Transport.make().await, None);
    let cut_off = link.cell().snapshot();
    let start = link.begin_under(ReqKind::Status, CutoverDecision::PassThrough);
    link.record(ReqKind::Status, start, &stopped(), None);
    let told = link.cell().snapshot();

    let seen = |snap: &ProxySnapshot| {
        (
            snap.bridge.status_text(),
            snap.may_still_run(),
            snap.has_what_a_stop_ends(),
        )
    };
    assert_eq!(seen(&cut_off), ("Disconnected", true, true));
    assert_eq!(seen(&told), ("Disconnected", false, false));
}
