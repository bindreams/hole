//! That a refresh of the socket's access list is the bridge's own work.

use super::ownership_tests::{manager, request, send, server, until};
use super::*;

/// The runtime's one blocking thread is taken when the client leaves, so the access list is set after that.
#[skuld::test]
fn a_refresh_whose_client_left_still_admits_the_bridges_own_traffic() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_owned());
        let admissions = Arc::clone(&routing.admissions);
        let (server, _shutdown) = server("refresh-left", &manager(MockProxy::new(), routing), dir.path());
        let (release, held) = hold_blocking_thread();
        held.await.unwrap();
        let mut refresh = send(&server.router, request("POST", ROUTE_REFRESH_ACCESS, None));
        assert!(poll_once(refresh.as_mut()).is_pending());

        drop(refresh);
        release.send(()).unwrap();
        server.detached.finish_access_refreshes().await;

        assert_eq!(admissions.load(Ordering::SeqCst), 1);
    });
}

/// Once the server has ended, a successor may own the machine's firewall rules.
#[skuld::test]
async fn a_stop_waits_for_the_admission_of_a_refresh() {
    let dir = tempfile::tempdir().unwrap();
    let routing = MockRouting::new(dir.path().to_owned());
    let admissions = Arc::clone(&routing.admissions);
    let (begun_tx, begun) = oneshot::channel();
    let (end, ended) = std::sync::mpsc::channel();
    *routing.held_admission.lock().unwrap() = Some((begun_tx, ended));
    let (server, shutdown) = server("stop-during-admission", &manager(MockProxy::new(), routing), dir.path());
    let mut refresh = send(&server.router, request("POST", ROUTE_REFRESH_ACCESS, None));
    until(&mut refresh, begun).await;

    drop(refresh);
    shutdown.cancel();
    let mut serve = Box::pin(server.run_until(shutdown.cancelled(), |_| {}));
    assert!(
        poll_once(serve.as_mut()).is_pending(),
        "the server ended while an admission was running"
    );
    end.send(()).unwrap();
    serve.await;

    assert_eq!(admissions.load(Ordering::SeqCst), 1);
}
