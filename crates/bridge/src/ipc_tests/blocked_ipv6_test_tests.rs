//! A server test while the session blocks IPv6.

use super::ownership_tests::{manager, request, send};
use super::*;

use hole_common::protocol::ServerTestOutcome;

use crate::connection::connection_tests::lasting_quiet;
use crate::dns::bootstrap::BootstrapResolver;
use crate::dns::forwarder::UpstreamCause;
use crate::test_support::doh_stub::FailingQuerier;

const EARLIER: ServerTestOutcome = ServerTestOutcome::Reachable { latency_ms: 12 };

struct Bridge {
    router: axum::Router,
    dir: tempfile::TempDir,
}

/// Lists `tested`, with [`EARLIER`] as its result, and `resolver` alone. No lookup through it succeeds. Each session
/// blocks IPv6 but to `connected`.
fn bridge(tested: &ServerEntry, resolver: &str, connected: &str) -> Bridge {
    let dir = tempfile::tempdir().unwrap();
    let changes = [
        SettingsChange::AddServers(vec![tested.clone()]),
        SettingsChange::SetDnsServers(vec![resolver.parse().unwrap()]),
    ];
    save_settings(dir.path(), changes);
    let earlier = ValidationState::tested_now(EARLIER);
    SettingsStore::new(dir.path(), None)
        .record_validation(&tested.id, earlier, &lasting_quiet())
        .unwrap();
    let routing = MockRouting {
        blocked_ipv6: Some(BlockedIpv6 {
            server: connected.parse().unwrap(),
        }),
        ..MockRouting::new(dir.path().to_owned())
    };
    let mut state = ipc_state(manager(MockProxy::new(), routing));
    let failing = FailingQuerier(UpstreamCause::Unreachable);
    Arc::get_mut(&mut state).unwrap().test_server_config.bootstrap = BootstrapResolver::with_querier(Arc::new(failing));
    Bridge {
        router: build_router(state, "test"),
        dir,
    }
}

impl Bridge {
    async fn connect(&self, server: &str) {
        let mut config = sample_config();
        config.server.server = server.into();
        let answer = send(&self.router, request("POST", ROUTE_START, Some(&config))).await;
        assert_eq!(answer.unwrap().status(), StatusCode::OK);
    }

    async fn disconnect(&self) {
        let answer = send(&self.router, request("POST", ROUTE_STOP, None)).await;
        assert_eq!(answer.unwrap().status(), StatusCode::OK);
    }

    async fn test(&self, target: &TestTarget) -> Result<ServerTestOutcome, String> {
        let request = http::Request::post(ROUTE_TEST_SERVER)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(target).unwrap().into())
            .unwrap();
        let answer = send(&self.router, request).await.unwrap();
        let status = answer.status();
        let body = answer.into_body().collect().await.unwrap().to_bytes();
        if status == StatusCode::OK {
            return Ok(serde_json::from_slice::<TestServerResponse>(&body).unwrap().outcome);
        }
        Err(serde_json::from_slice::<ErrorResponse>(&body).unwrap().message)
    }

    /// The result that the settings hold of the tested server.
    fn kept(&self) -> Option<ServerTestOutcome> {
        let settings = SettingsStore::new(self.dir.path(), None).settings();
        let Settings::Read { settings, .. } = &*settings else {
            panic!("{settings:?}");
        };
        settings.servers[0].validation.as_ref().map(|v| v.outcome.clone())
    }
}

/// Nothing listens at port 0, so a test that dials is over at once.
fn server_at(address: &str) -> ServerEntry {
    ServerEntry {
        server: address.into(),
        server_port: 0,
        ..sample_config().server
    }
}

fn targets(tested: &ServerEntry, resolver: &str) -> [TestTarget; 2] {
    let dns = DnsConfig {
        servers: vec![resolver.parse().unwrap()],
        ..DnsConfig::default()
    };
    [
        TestTarget::Stored { id: tested.id.clone() },
        TestTarget::Explicit {
            entry: Box::new(tested.clone()),
            dns,
        },
    ]
}

#[skuld::test]
async fn a_test_that_blocked_ipv6_prevents_is_refused_and_the_last_result_stays() {
    for (address, resolver) in [("2001:db8::7", "192.0.2.53"), ("tested.example", "2001:db8::53")] {
        let tested = server_at(address);
        for target in targets(&tested, resolver) {
            let bridge = bridge(&tested, resolver, "127.0.0.1");
            bridge.connect("127.0.0.1").await;

            let refused = "Hole blocks IPv6 on this computer while it is connected, so this server was not tested. \
                           Disconnect, then test again.";
            assert_eq!(bridge.test(&target).await, Err(refused.to_owned()), "{address}");
            assert_eq!(bridge.kept(), Some(EARLIER), "{address}");

            bridge.disconnect().await;
            let answered = bridge.test(&target).await;
            assert!(answered.is_ok(), "{address}, disconnected: {answered:?}");
        }
    }
}

#[skuld::test]
async fn the_connected_ipv6_server_is_tested_while_ipv6_is_blocked() {
    const CONNECTED: &str = "2001:db8::7";
    let tested = server_at(CONNECTED);
    for target in targets(&tested, "192.0.2.53") {
        let bridge = bridge(&tested, "192.0.2.53", CONNECTED);
        bridge.connect(CONNECTED).await;
        let answered = bridge.test(&target).await;
        assert!(answered.is_ok(), "{answered:?}");
    }
}
