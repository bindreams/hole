//! What a request does while the bridge asks for its group, and that a refresh of the socket's access list is the
//! bridge's own work.

use super::ownership_tests::{manager, request, send, server, until};
use super::*;
use crate::own_group::own_group_tests::HeldLookup;

/// The lookup can wait for a directory that the block makes unreachable, so the way out of the block cannot wait for it.
#[skuld::test]
fn an_unblock_is_answered_while_a_start_waits_for_the_group() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
        let mut lookup = HeldLookup::new(dir.path());
        let pm = ProxyManager::new(MockProxy::new(), MockRouting::new(dir.path().to_owned()));
        let manager = Arc::new(Mutex::new(pm.with_own_group(lookup.own_group.clone())));
        let (server, _shutdown) = server("unblock-during-group-lookup", &manager, dir.path());
        let mut starting = send(&server.router, request("POST", ROUTE_START, Some(&sample_config())));
        let mut under_lock = None;
        until(&mut starting, async { under_lock = lookup.begun.recv().await }).await;
        assert_eq!(
            under_lock,
            Some(false),
            "the start holds the cover lock, which an Unblock needs, while it asks for the group"
        );

        let unblocked = send(&server.router, request("POST", ROUTE_UNBLOCK, None)).await;

        assert_eq!(unblocked.unwrap().status(), 200);
        drop(lookup.end);
        let _ = starting.await;
    });
}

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

/// A lookup that does not return must not keep the bridge from ending.
#[skuld::test]
async fn a_stop_ends_a_refresh_that_waits_for_the_group() {
    let dir = tempfile::tempdir().unwrap();
    let routing = MockRouting::new(dir.path().to_owned());
    let admissions = Arc::clone(&routing.admissions);
    let mut lookup = HeldLookup::new(dir.path());
    let pm = ProxyManager::new(MockProxy::new(), routing).with_own_group(lookup.own_group.clone());
    #[allow(clippy::disallowed_methods)]
    // Test-side root token; production roots live at the three entry points.
    let shutdown = CancellationToken::new();
    let state = IpcState::new(
        Arc::new(Mutex::new(pm)),
        "test",
        dir.path().to_owned(),
        PathBuf::new(),
        Lifecycle::new(shutdown.clone()),
    );
    let mut refresh = Box::pin(refresh_access(Arc::new(state)));
    tokio::select! {
        biased;
        under_lock = lookup.begun.recv() => assert_eq!(under_lock, Some(false)),
        ended = &mut refresh => panic!("the refresh did not wait for the group: {ended:?}"),
    }

    shutdown.cancel();

    assert!(poll_once(refresh.as_mut()).is_ready());
    assert_eq!(admissions.load(Ordering::SeqCst), 0);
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
