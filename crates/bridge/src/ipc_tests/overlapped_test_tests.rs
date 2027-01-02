//! What a start or a stop of the session does to a server test that it overlaps.

use super::ownership_tests::{manager, request, send, until, Manager, Sent};
use super::*;

use std::net::IpAddr;

use futures::FutureExt;
use hole_common::protocol::{ServerTestOutcome, LATENCY_VALIDATED_ON_CONNECT};
use tokio::sync::mpsc;

use crate::dns::bootstrap::{BootstrapResolver, DohQuerier};
use crate::dns::forwarder::UpstreamCause;
use crate::test_support::doh_stub::WiringStubQuerier;

const HOST: &str = "tested.example";

// Fixtures ============================================================================================================

/// Lets a run of a test go on from its lookup of [`HOST`].
type Run = oneshot::Sender<Lookup>;

#[derive(Debug)]
enum Lookup {
    /// Nothing listens at the server, so the run is over at once, and not as a failed lookup.
    Finds,
    Fails,
}

/// Holds each run of a server test at its first lookup.
struct HeldRuns {
    begun: mpsc::UnboundedSender<Run>,
    finds: WiringStubQuerier,
}

fn finds_host(at: &str) -> WiringStubQuerier {
    WiringStubQuerier {
        host: HOST.into(),
        ip: at.parse().unwrap(),
    }
}

#[async_trait::async_trait]
impl DohQuerier for HeldRuns {
    async fn query(&self, server: IpAddr, wire: &[u8]) -> Result<Vec<u8>, UpstreamCause> {
        let query = hickory_proto::op::Message::from_vec(wire).unwrap();
        // The second lookup of a run whose first one gave no address.
        if query.queries[0].query_type() != hickory_proto::rr::RecordType::A {
            return match self.finds.ip {
                IpAddr::V4(_) => Err(UpstreamCause::Unreachable),
                IpAddr::V6(_) => self.finds.query(server, wire).await,
            };
        }
        let (run, lookup) = oneshot::channel();
        self.begun.send(run).unwrap();
        match lookup.await.expect("the test lets each run go on") {
            Lookup::Finds => self.finds.query(server, wire).await,
            Lookup::Fails => Err(UpstreamCause::Unreachable),
        }
    }
}

struct Bridge {
    manager: Manager,
    state: Arc<IpcState<MockProxy, MockRouting>>,
    router: axum::Router,
    dir: tempfile::TempDir,
    /// The runs that have begun.
    runs: mpsc::UnboundedReceiver<Run>,
}

fn tested_server() -> ServerEntry {
    ServerEntry {
        server: HOST.into(),
        server_port: 0,
        ..sample_config().server
    }
}

fn one_resolver() -> DnsConfig {
    DnsConfig {
        servers: vec!["192.0.2.53".parse().unwrap()],
        ..DnsConfig::default()
    }
}

/// [`tested_server`] is listed and selected.
fn bridge(proxy: MockProxy) -> Bridge {
    bridge_finding("127.0.0.1", proxy, None)
}

/// [`tested_server`] is at the address `at`, and each session blocks IPv6 as `blocked_ipv6` says.
fn bridge_finding(at: &str, proxy: MockProxy, blocked_ipv6: Option<BlockedIpv6>) -> Bridge {
    let dir = tempfile::tempdir().unwrap();
    let server = tested_server();
    let changes = [
        SettingsChange::AddServers(vec![server.clone()]),
        SettingsChange::SelectServer { id: server.id },
        SettingsChange::SetDnsEnabled(false),
        SettingsChange::SetDnsServers(one_resolver().servers),
    ];
    save_settings(dir.path(), changes);
    let routing = MockRouting {
        blocked_ipv6,
        ..MockRouting::new(dir.path().to_owned())
    };
    let manager = manager(proxy, routing);
    let (begun, runs) = mpsc::unbounded_channel();
    let held = HeldRuns {
        begun,
        finds: finds_host(at),
    };
    let mut state = ipc_state(Arc::clone(&manager));
    let unshared = Arc::get_mut(&mut state).unwrap();
    unshared.test_server_config.bootstrap = BootstrapResolver::with_querier(Arc::new(held));
    let router = build_router(Arc::clone(&state), "test");
    Bridge {
        manager,
        state,
        router,
        dir,
        runs,
    }
}

fn stored() -> TestTarget {
    TestTarget::Stored { id: tested_server().id }
}

fn explicit_target() -> TestTarget {
    TestTarget::Explicit {
        entry: Box::new(tested_server()),
        dns: one_resolver(),
    }
}

fn post<T: serde::Serialize>(route: &str, body: &T) -> http::Request<axum::body::Body> {
    http::Request::post(route)
        .header("content-type", "application/json")
        .body(serde_json::to_vec(body).unwrap().into())
        .unwrap()
}

impl Bridge {
    fn test(&self, target: &TestTarget) -> Sent {
        send(&self.router, post(ROUTE_TEST_SERVER, target))
    }

    /// Polls `test` until its next run has begun.
    async fn next_run(&mut self, test: &mut Sent) -> Run {
        let mut run = None;
        until(test, async { run = self.runs.recv().await }).await;
        run.unwrap()
    }

    /// A connect with a config of its own, so that it stores nothing about a server.
    fn start(&self) -> Sent {
        send(&self.router, request("POST", ROUTE_START, Some(&sample_config())))
    }

    fn send(&self, method: &str, route: &str) -> Sent {
        send(&self.router, request(method, route, None))
    }

    /// What the settings file says about the server.
    fn validation(&self) -> Option<ServerTestOutcome> {
        let settings = SettingsStore::new(self.dir.path(), None).settings();
        let Settings::Read { settings, .. } = &*settings else {
            panic!("{settings:?}");
        };
        settings.servers[0].validation.as_ref().map(|v| v.outcome.clone())
    }
}

async fn status(sent: Sent) -> u16 {
    sent.await.unwrap().status().as_u16()
}

async fn outcome(test: Sent) -> ServerTestOutcome {
    let answer = test.await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let body = answer.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice::<TestServerResponse>(&body).unwrap().outcome
}

// Tests ===============================================================================================================

/// What takes place while a run is held at its lookup.
#[derive(Debug, Clone, Copy)]
enum Meanwhile {
    Start,
    FailedStart,
    Stop,
    /// A Status finds the session dead, and ends it.
    EndOfADeadSession,
}

/// The overlapped run fails, which says nothing of the server. The start or the stop does not wait for the test.
#[skuld::test]
async fn a_test_that_a_start_or_a_stop_overlapped_runs_again() {
    use Meanwhile::{EndOfADeadSession, FailedStart, Start, Stop};
    for meanwhile in [Start, FailedStart, Stop, EndOfADeadSession] {
        for target in [stored(), explicit_target()] {
            let is_stored = matches!(target, TestTarget::Stored { .. });
            let case = format!("{meanwhile:?}, stored: {is_stored}");
            let (proxy, connected) = match meanwhile {
                Start => (MockProxy::new(), false),
                FailedStart => (MockProxy::failing(), false),
                Stop => (MockProxy::new(), true),
                EndOfADeadSession => (MockProxy::new(), true),
            };
            let crashed = Arc::clone(&proxy.crashed);
            let mut bridge = bridge(proxy);
            if connected {
                assert_eq!(status(bridge.start()).await, 200, "{case}");
            }
            let mut test = bridge.test(&target);
            let overlapped = bridge.next_run(&mut test).await;

            let (answer, expected) = match meanwhile {
                Start => (status(bridge.start()).await, 200),
                FailedStart => (status(bridge.start()).await, 500),
                Stop => (status(bridge.send("POST", ROUTE_STOP)).await, 200),
                EndOfADeadSession => {
                    crashed.store(true, Ordering::SeqCst);
                    (status(bridge.send("GET", ROUTE_STATUS)).await, 200)
                }
            };
            assert_eq!(answer, expected, "{case}");
            overlapped.send(Lookup::Fails).unwrap();

            let alone = bridge.next_run(&mut test).await;
            assert_eq!(bridge.validation(), None, "{case}");
            alone.send(Lookup::Finds).unwrap();
            let answered = outcome(test).await;
            assert_ne!(answered, ServerTestOutcome::DnsFailed, "{case}");
            assert_eq!(bridge.validation(), is_stored.then_some(answered), "{case}");
        }
    }
}

/// The block that kept the run from the server went with the session.
#[skuld::test]
async fn a_refusal_for_blocked_ipv6_that_a_stop_overlapped_is_not_answered() {
    for target in [stored(), explicit_target()] {
        let blocked = BlockedIpv6 {
            server: "127.0.0.1".parse().unwrap(),
        };
        let mut bridge = bridge_finding("2001:db8::7", MockProxy::new(), Some(blocked));
        assert_eq!(status(bridge.start()).await, 200);
        let mut test = bridge.test(&target);
        let overlapped = bridge.next_run(&mut test).await;
        assert_eq!(status(bridge.send("POST", ROUTE_STOP)).await, 200);
        overlapped.send(Lookup::Finds).unwrap();

        let alone = bridge.next_run(&mut test).await;
        alone.send(Lookup::Finds).unwrap();
        assert_eq!(status(test).await, 200);
    }
}

/// Neither begins or ends a session.
#[skuld::test]
async fn a_test_that_a_status_or_a_refused_start_overlapped_is_answered() {
    let mut bridge = bridge(MockProxy::new());
    assert_eq!(status(bridge.start()).await, 200);
    let mut test = bridge.test(&stored());
    let run = bridge.next_run(&mut test).await;

    assert_eq!(status(bridge.send("GET", ROUTE_STATUS)).await, 200);
    assert_eq!(status(bridge.start()).await, 500, "a session runs already");
    run.send(Lookup::Fails).unwrap();

    let answered = tokio::select! {
        answered = outcome(test) => answered,
        _ = bridge.runs.recv() => panic!("it ran again"),
    };
    assert_eq!(answered, ServerTestOutcome::DnsFailed);
}

#[skuld::test]
async fn a_test_begins_once_a_start_or_a_stop_under_way_has_ended() {
    for is_stop in [false, true] {
        let (entered_tx, entered) = oneshot::channel();
        let gate = Arc::new(tokio::sync::Notify::new());
        let held = Arc::new(HeldStop::default());
        let proxy = match is_stop {
            false => MockProxy::gated(Arc::clone(&gate)).with_entered_signal(entered_tx),
            true => MockProxy {
                held_stop: Some(Arc::clone(&held)),
                ..MockProxy::new()
            },
        };
        let mut bridge = bridge(proxy);
        let mut under_way = match is_stop {
            false => bridge.start(),
            true => {
                assert_eq!(status(bridge.start()).await, 200);
                bridge.send("POST", ROUTE_STOP)
            }
        };
        match is_stop {
            false => until(&mut under_way, entered).await,
            true => until(&mut under_way, held.entered.notified()).await,
        }
        let mut test = bridge.test(&explicit_target());

        assert!(poll_once(test.as_mut()).is_pending());
        assert!(bridge.runs.try_recv().is_err(), "stop: {is_stop}: it began already");

        match is_stop {
            false => gate.notify_one(),
            true => held.gate.notify_one(),
        }
        assert_eq!(status(under_way).await, 200, "stop: {is_stop}");
        let run = bridge.next_run(&mut test).await;
        run.send(Lookup::Finds).unwrap();
        assert_ne!(outcome(test).await, ServerTestOutcome::DnsFailed, "stop: {is_stop}");
    }
}

/// The connect reached the very server that the test, begun before it, then fails to reach.
#[skuld::test]
async fn a_test_begun_before_a_connect_leaves_what_the_connect_stored() {
    let mut bridge = bridge(MockProxy::new());
    let resolver = Arc::new(finds_host("127.0.0.1"));
    bridge.manager.lock().await.set_bootstrap_querier_for_test(resolver);
    let mut test = bridge.test(&stored());
    let overlapped = bridge.next_run(&mut test).await;

    let connect = send(&bridge.router, post(ROUTE_START, &SessionSource::Settings));
    assert_eq!(status(connect).await, 200);
    overlapped.send(Lookup::Fails).unwrap();

    let _alone = bridge.next_run(&mut test).await;
    let by_the_connect = ServerTestOutcome::Reachable {
        latency_ms: LATENCY_VALIDATED_ON_CONNECT,
    };
    assert_eq!(bridge.validation(), Some(by_the_connect));
}

#[skuld::test]
async fn a_repeated_test_ends_with_its_client() {
    let mut bridge = bridge(MockProxy::new());
    let mut test = bridge.test(&stored());
    let overlapped = bridge.next_run(&mut test).await;
    assert_eq!(status(bridge.start()).await, 200);
    overlapped.send(Lookup::Fails).unwrap();
    let again = bridge.next_run(&mut test).await;

    drop(test);

    assert!(again.is_closed(), "the run goes on");
    let turn = bridge.state.server_turns.take(&tested_server().id).now_or_never();
    assert!(turn.is_some(), "the test has its turn still");
}
