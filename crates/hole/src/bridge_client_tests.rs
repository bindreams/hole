use super::*;
use axum::Json;
use hole_common::protocol::ConnectionState;
use hole_common::protocol::{
    BridgeRequest, BridgeResponse, CoverPresence, DiagnosticsResponse, EmptyResponse, MetricsResponse, StatusResponse,
};
use hole_common::update_asset::PlatformKind;
use hyper::body::Incoming;
use std::path::PathBuf;

// Helpers =============================================================================================================

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Runtime::new().unwrap()
}

fn test_socket_path(suffix: &str) -> PathBuf {
    std::env::temp_dir().join(format!("hole-test-{}-{suffix}.sock", std::process::id()))
}

/// Spawn a mock HTTP bridge that responds to requests with canned responses.
async fn spawn_mock_bridge(path: &std::path::Path) -> tokio::task::JoinHandle<()> {
    let listener = hole_bridge::socket::LocalListener::bind(path).unwrap();

    let router = axum::Router::new()
        .route(
            hole_common::protocol::ROUTE_STATUS,
            axum::routing::get(|| async {
                Json(StatusResponse {
                    state: ConnectionState::Stopped,
                    uptime_secs: 0,
                    error: None,
                    invalid_filters: Vec::new(),
                    udp_proxy_available: true,
                    ipv6_bypass_available: true,
                    lockdown_enabled: false,
                    cover_presence: CoverPresence::Absent,
                    release_unconfirmed: false,
                    blocked_until_connected: false,
                    settings_revision: hole_common::settings::Revision::absent(),
                    folder_repair: hole_common::protocol::FolderRepair::None,
                })
            }),
        )
        .route(
            hole_common::protocol::ROUTE_START,
            axum::routing::post(|| async { Json(EmptyResponse {}) }),
        )
        .route(
            hole_common::protocol::ROUTE_STOP,
            axum::routing::post(|| async { Json(EmptyResponse {}) }),
        )
        .route(
            hole_common::protocol::ROUTE_CANCEL,
            axum::routing::post(|| async { Json(EmptyResponse {}) }),
        )
        .route(
            hole_common::protocol::ROUTE_RELOAD,
            axum::routing::post(|| async { Json(EmptyResponse {}) }),
        )
        .route(
            hole_common::protocol::ROUTE_METRICS,
            axum::routing::get(|| async {
                Json(MetricsResponse {
                    bytes_in: 1024,
                    bytes_out: 512,
                    speed_in_bps: 2048,
                    speed_out_bps: 1024,
                    uptime_secs: 120,
                    filter: None,
                })
            }),
        )
        .route(
            hole_common::protocol::ROUTE_DIAGNOSTICS,
            axum::routing::get(|| async {
                Json(DiagnosticsResponse {
                    app: "ok".to_string(),
                    bridge: "ok".to_string(),
                    network: "ok".to_string(),
                    vpn_server: "ok".to_string(),
                    internet: "ok".to_string(),
                })
            }),
        )
        .layer(axum::middleware::map_response(
            |mut resp: axum::response::Response| async move {
                resp.headers_mut().insert(
                    "x-hole-bridge-version",
                    axum::http::HeaderValue::from_static(hole::version::VERSION),
                );
                resp
            },
        ));

    tokio::spawn(async move {
        let stream = listener.accept().await.unwrap();
        let io = hyper_util::rt::TokioIo::new(stream);
        let service = hyper::service::service_fn(move |req: http::Request<Incoming>| {
            let router = router.clone();
            async move {
                use tower::ServiceExt;
                let resp = router.oneshot(req.map(axum::body::Body::new)).await.unwrap();
                Ok::<_, std::convert::Infallible>(resp)
            }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(io, service)
            .await;
    })
}

// Tests ===============================================================================================================

#[skuld::test]
fn send_status_request_receives_response() {
    rt().block_on(async {
        let path = test_socket_path("status");
        let _mock = spawn_mock_bridge(&path).await;

        let mut client = BridgeClient::connect(&path).await.unwrap();
        let resp = client.send(BridgeRequest::Status).await.unwrap();

        assert_eq!(
            resp,
            BridgeResponse::Status {
                state: ConnectionState::Stopped,
                uptime_secs: 0,
                error: None,
                invalid_filters: Vec::new(),
                udp_proxy_available: true,
                ipv6_bypass_available: true,
                lockdown_enabled: false,
                cover_presence: CoverPresence::Absent,
                release_unconfirmed: false,
                blocked_until_connected: false,
                settings_revision: hole_common::settings::Revision::absent(),
                folder_repair: hole_common::protocol::FolderRepair::None,
            }
        );
    });
}

#[skuld::test]
fn the_status_carries_the_revision_the_bridge_sent() {
    rt().block_on(async {
        let path = test_socket_path("status-revision");
        let listener = hole_bridge::socket::LocalListener::bind(&path).unwrap();
        let sent = hole_common::settings::Revision::fresh();
        let status = StatusResponse {
            state: ConnectionState::Stopped,
            uptime_secs: 0,
            error: None,
            invalid_filters: Vec::new(),
            udp_proxy_available: true,
            ipv6_bypass_available: true,
            lockdown_enabled: false,
            cover_presence: CoverPresence::Absent,
            release_unconfirmed: false,
            blocked_until_connected: false,
            settings_revision: sent.clone(),
            folder_repair: hole_common::protocol::FolderRepair::None,
        };
        let answer = move || async move { Json(status) };
        let router = axum::Router::new().route(hole_common::protocol::ROUTE_STATUS, axum::routing::get(answer));
        let _bridge = serve_one(listener, stamp_version(router));

        let mut client = BridgeClient::connect(&path).await.unwrap();
        let got = client.send(BridgeRequest::Status).await.unwrap();

        assert!(
            matches!(&got, BridgeResponse::Status { settings_revision, .. } if *settings_revision == sent),
            "sent {sent:?}, got {got:?}"
        );
    });
}

#[skuld::test]
fn send_start_receives_ack() {
    rt().block_on(async {
        let path = test_socket_path("start");
        let _mock = spawn_mock_bridge(&path).await;

        let mut client = BridgeClient::connect(&path).await.unwrap();
        let resp = client
            .send(BridgeRequest::Start {
                attempt_id: "id-123".parse().unwrap(),
                on_startup: Some(hole_common::config::StartupBehavior::default()),
                config: hole_common::protocol::ProxyConfig {
                    server: hole_common::config::ServerEntry {
                        id: "id".into(),
                        name: "S".into(),
                        server: "1.2.3.4".into(),
                        server_port: 8388,
                        method: "aes-256-gcm".into(),
                        password: "pw".into(),
                        plugin: None,
                        plugin_opts: None,
                        validation: None,
                    },
                    local_port: 4073,
                    tunnel_mode: hole_common::protocol::TunnelMode::Full,
                    filters: Vec::new(),
                    dns: hole_common::config::DnsConfig {
                        enabled: false,
                        ..hole_common::config::DnsConfig::default()
                    },
                    proxy_socks5: true,
                    proxy_http: false,
                    local_port_http: 4074,
                    diagnostic_plugin_tap: false,
                },
            })
            .await
            .unwrap();
        assert_eq!(resp, BridgeResponse::Ack);
    });
}

#[skuld::test]
fn multiple_requests_on_same_client() {
    rt().block_on(async {
        let path = test_socket_path("multi");
        let _mock = spawn_mock_bridge(&path).await;

        let mut client = BridgeClient::connect(&path).await.unwrap();

        let r1 = client.send(BridgeRequest::Status).await.unwrap();
        assert!(matches!(r1, BridgeResponse::Status { .. }));

        let r2 = client.send(BridgeRequest::Stop).await.unwrap();
        assert_eq!(r2, BridgeResponse::Ack);
    });
}

#[skuld::test]
fn connect_to_nonexistent_returns_error() {
    rt().block_on(async {
        let path = test_socket_path("nonexistent");
        let _ = std::fs::remove_file(&path);
        let result = BridgeClient::connect(&path).await;
        assert!(result.is_err());
    });
}

#[skuld::test]
fn permission_denied_maps_to_variant() {
    let io_err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "access denied");
    let client_err = super::map_connect_error(io_err);
    assert!(
        matches!(client_err, ClientError::PermissionDenied),
        "expected PermissionDenied, got: {client_err:?}"
    );
}

#[skuld::test]
fn other_io_error_maps_to_connection() {
    let io_err = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused");
    let client_err = super::map_connect_error(io_err);
    assert!(
        matches!(client_err, ClientError::Connection(_)),
        "expected Connection, got: {client_err:?}"
    );
}

/// Read one request's header block from `stream`.
async fn read_request_head(stream: &mut hole_bridge::socket::LocalStream) {
    use tokio::io::AsyncReadExt;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        assert_eq!(
            stream.read(&mut byte).await.unwrap(),
            1,
            "the request ends with its header block"
        );
        head.push(byte[0]);
    }
}

#[skuld::test]
fn a_connection_closed_before_the_answer_is_a_transport_error() {
    rt().block_on(async {
        let path = test_socket_path("closes");
        let listener = hole_bridge::socket::LocalListener::bind(&path).unwrap();
        let _server = tokio::spawn(async move {
            let mut stream = listener.accept().await.unwrap();
            read_request_head(&mut stream).await;
            drop(stream);
        });
        let mut client = BridgeClient::connect(&path).await.unwrap();
        let result = client.send(BridgeRequest::Status).await;
        assert!(matches!(result, Err(ClientError::Transport(_))), "got {result:?}");
    });
}

#[skuld::test]
fn a_request_on_a_connection_the_bridge_closed_is_not_sent() {
    rt().block_on(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let path = test_socket_path("closed-idle");
        let listener = hole_bridge::socket::LocalListener::bind(&path).unwrap();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        let _server = tokio::spawn(async move {
            let mut stream = listener.accept().await.unwrap();
            stream.shutdown().await.unwrap();
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).await.unwrap();
            closed_tx.send(rest).unwrap();
        });
        let mut client = BridgeClient::connect(&path).await.unwrap();
        // The client's end has closed too: nothing it sends from now on can reach the bridge.
        assert_eq!(closed_rx.await.unwrap(), b"");
        let result = client.send(BridgeRequest::Status).await;
        assert!(matches!(result, Err(ClientError::Closed(_))), "got {result:?}");
    });
}

#[skuld::test]
fn a_status_body_over_the_limit_is_an_unusable_reply() {
    rt().block_on(async {
        let path = test_socket_path("status-big");
        let listener = hole_bridge::socket::LocalListener::bind(&path).unwrap();
        let body = "x".repeat(MAX_RESPONSE_SIZE + 1);
        let router = stamp_version(axum::Router::new().route(
            hole_common::protocol::ROUTE_STATUS,
            axum::routing::get(move || async move { body }),
        ));
        let _m = serve_one(listener, router);
        let mut client = BridgeClient::connect(&path).await.unwrap();
        let result = client.send(BridgeRequest::Status).await;
        assert!(
            matches!(result, Err(ClientError::UnusableReply(ReplyError::OverLimit(_)))),
            "got {result:?}"
        );
    });
}

#[skuld::test]
fn a_status_body_cut_off_by_a_closed_connection_is_a_transport_error() {
    rt().block_on(async {
        use tokio::io::AsyncWriteExt;
        let path = test_socket_path("status-cut");
        let listener = hole_bridge::socket::LocalListener::bind(&path).unwrap();
        let _server = tokio::spawn(async move {
            let mut stream = listener.accept().await.unwrap();
            read_request_head(&mut stream).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nx-hole-bridge-version: {}\r\ncontent-length: 100\r\n\r\n{{\"running\"",
                hole::version::VERSION
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            drop(stream);
        });
        let mut client = BridgeClient::connect(&path).await.unwrap();
        let result = client.send(BridgeRequest::Status).await;
        assert!(matches!(result, Err(ClientError::Transport(_))), "got {result:?}");
    });
}

#[skuld::test]
fn send_cancel_receives_ack() {
    rt().block_on(async {
        let path = test_socket_path("cancel");
        let _mock = spawn_mock_bridge(&path).await;

        let mut client = BridgeClient::connect(&path).await.unwrap();
        let resp = client
            .send(BridgeRequest::Cancel {
                attempt_id: "cancel-1".parse().unwrap(),
            })
            .await
            .unwrap();
        assert_eq!(resp, BridgeResponse::Ack);
    });
}

#[skuld::test]
fn start_cancel_and_set_lockdown_send_attempt_id_header() {
    // The bridge takes a request back by this header.
    rt().block_on(async {
        let path = test_socket_path("attempt-id-header");
        let listener = hole_bridge::socket::LocalListener::bind(&path).unwrap();
        let captured: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));

        let mk = |route: &'static str, cap: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>| {
            axum::routing::post(move |headers: axum::http::HeaderMap| {
                let cap = cap.clone();
                async move {
                    let id = headers
                        .get("x-hole-attempt-id")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("<missing>")
                        .to_owned();
                    cap.lock().unwrap().push((route.to_owned(), id));
                    Json(EmptyResponse {})
                }
            })
        };
        let router = axum::Router::new()
            .route(hole_common::protocol::ROUTE_START, mk("start", captured.clone()))
            .route(hole_common::protocol::ROUTE_CANCEL, mk("cancel", captured.clone()))
            .route(hole_common::protocol::ROUTE_LOCKDOWN, mk("lockdown", captured.clone()))
            .layer(axum::middleware::map_response(
                |mut resp: axum::response::Response| async move {
                    resp.headers_mut().insert(
                        "x-hole-bridge-version",
                        axum::http::HeaderValue::from_static(hole::version::VERSION),
                    );
                    resp
                },
            ));

        // One pooled BridgeClient connection serves every request (keep-alive).
        let server = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            let io = hyper_util::rt::TokioIo::new(stream);
            let service = hyper::service::service_fn(move |req: http::Request<Incoming>| {
                let router = router.clone();
                async move {
                    use tower::ServiceExt;
                    let resp = router.oneshot(req.map(axum::body::Body::new)).await.unwrap();
                    Ok::<_, std::convert::Infallible>(resp)
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, service)
                .await;
        });

        let mut client = BridgeClient::connect(&path).await.unwrap();
        client
            .send(BridgeRequest::Start {
                config: hole_common::protocol::ProxyConfig::default(),
                attempt_id: "id-123".parse().unwrap(),
                on_startup: Some(hole_common::config::StartupBehavior::default()),
            })
            .await
            .unwrap();
        client
            .send(BridgeRequest::Cancel {
                attempt_id: "id-123".parse().unwrap(),
            })
            .await
            .unwrap();

        client
            .send(BridgeRequest::LockdownOn {
                attempt_id: "id-456".parse().unwrap(),
            })
            .await
            .unwrap();

        drop(client);
        let _ = server.await;
        let got = captured.lock().unwrap().clone();
        assert_eq!(
            got,
            vec![
                ("start".to_owned(), "id-123".to_owned()),
                ("cancel".to_owned(), "id-123".to_owned()),
                ("lockdown".to_owned(), "id-456".to_owned()),
            ]
        );
    });
}

#[skuld::test]
fn lockdown_on_that_the_bridge_refuses_after_an_unblock_is_withdrawn() {
    rt().block_on(async {
        let path = test_socket_path("lockdown-withdrawn");
        let refused = axum::routing::post(|| async {
            let message = "Unblock Network was asked for after this".to_owned();
            (http::StatusCode::CONFLICT, Json(ErrorResponse { message }))
        });
        let router = axum::Router::new().route(hole_common::protocol::ROUTE_LOCKDOWN, refused);
        let _server = crate::state::state_tests::serve_router(&path, router).await;
        let mut client = BridgeClient::connect(&path).await.unwrap();

        let answer = client
            .send(BridgeRequest::LockdownOn {
                attempt_id: "a".parse().unwrap(),
            })
            .await;

        assert!(matches!(answer, Err(ClientError::Withdrawn)), "{answer:?}");
    });
}

#[skuld::test]
fn start_sends_x_hole_on_startup_header_only_when_a_preference_is_pushed() {
    // The wire seam for the bridge-owned startup connect: a Start carrying `Some` preference
    // (the GUI's case) sends it on the wire; `None` (the CLI's case — no
    // Settings preference to push) omits the header entirely rather than
    // sending some default, so the bridge knows to leave whatever it already
    // has persisted untouched (see `crate::bridge_client`'s `Start` arm and
    // `hole_bridge::ipc::on_startup_from`).
    rt().block_on(async {
        let path = test_socket_path("on-startup-header");
        let listener = hole_bridge::socket::LocalListener::bind(&path).unwrap();
        let captured: std::sync::Arc<std::sync::Mutex<Vec<String>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let cap = captured.clone();
        let router = axum::Router::new()
            .route(
                hole_common::protocol::ROUTE_START,
                axum::routing::post(move |headers: axum::http::HeaderMap| {
                    let cap = cap.clone();
                    async move {
                        let v = headers
                            .get("x-hole-on-startup")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("<absent>")
                            .to_owned();
                        cap.lock().unwrap().push(v);
                        Json(EmptyResponse {})
                    }
                }),
            )
            .layer(axum::middleware::map_response(
                |mut resp: axum::response::Response| async move {
                    resp.headers_mut().insert(
                        "x-hole-bridge-version",
                        axum::http::HeaderValue::from_static(hole::version::VERSION),
                    );
                    resp
                },
            ));
        let server = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            let io = hyper_util::rt::TokioIo::new(stream);
            let service = hyper::service::service_fn(move |req: http::Request<Incoming>| {
                let router = router.clone();
                async move {
                    use tower::ServiceExt;
                    let resp = router.oneshot(req.map(axum::body::Body::new)).await.unwrap();
                    Ok::<_, std::convert::Infallible>(resp)
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, service)
                .await;
        });

        let mut client = BridgeClient::connect(&path).await.unwrap();
        use hole_common::config::StartupBehavior;
        for on_startup in [
            Some(StartupBehavior::DoNotConnect),
            Some(StartupBehavior::RestoreLastState),
            Some(StartupBehavior::AlwaysConnect),
            None,
        ] {
            client
                .send(BridgeRequest::Start {
                    config: hole_common::protocol::ProxyConfig::default(),
                    attempt_id: "id".parse().unwrap(),
                    on_startup,
                })
                .await
                .unwrap();
        }
        drop(client);
        let _ = server.await;
        assert_eq!(
            captured.lock().unwrap().clone(),
            vec![
                "do_not_connect".to_owned(),
                "restore_last_state".to_owned(),
                "always_connect".to_owned(),
                "<absent>".to_owned(),
            ],
            "Some(_) must send the mapped header; None must omit it entirely"
        );
    });
}

#[skuld::test]
fn send_reload_receives_ack() {
    rt().block_on(async {
        let path = test_socket_path("reload");
        let _mock = spawn_mock_bridge(&path).await;

        let mut client = BridgeClient::connect(&path).await.unwrap();
        let resp = client
            .send(BridgeRequest::Reload {
                config: hole_common::protocol::ProxyConfig {
                    server: hole_common::config::ServerEntry {
                        id: "id".into(),
                        name: "S".into(),
                        server: "1.2.3.4".into(),
                        server_port: 8388,
                        method: "aes-256-gcm".into(),
                        password: "pw".into(),
                        plugin: None,
                        plugin_opts: None,
                        validation: None,
                    },
                    local_port: 4073,
                    tunnel_mode: hole_common::protocol::TunnelMode::Full,
                    filters: Vec::new(),
                    dns: hole_common::config::DnsConfig {
                        enabled: false,
                        ..hole_common::config::DnsConfig::default()
                    },
                    proxy_socks5: true,
                    proxy_http: false,
                    local_port_http: 4074,
                    diagnostic_plugin_tap: false,
                },
            })
            .await
            .unwrap();
        assert_eq!(resp, BridgeResponse::Ack);
    });
}

/// Spawn a mock bridge that returns a 500 typed `StartError` for POST /start.
async fn spawn_error_bridge(path: &std::path::Path) -> tokio::task::JoinHandle<()> {
    use hole_common::protocol::StartError;

    let listener = hole_bridge::socket::LocalListener::bind(path).unwrap();

    let router = axum::Router::new()
        .route(
            hole_common::protocol::ROUTE_STATUS,
            axum::routing::get(|| async {
                Json(StatusResponse {
                    state: ConnectionState::Stopped,
                    uptime_secs: 0,
                    error: None,
                    invalid_filters: Vec::new(),
                    udp_proxy_available: true,
                    ipv6_bypass_available: true,
                    lockdown_enabled: false,
                    cover_presence: CoverPresence::Absent,
                    release_unconfirmed: false,
                    blocked_until_connected: false,
                    settings_revision: hole_common::settings::Revision::absent(),
                    folder_repair: hole_common::protocol::FolderRepair::None,
                })
            }),
        )
        .route(
            hole_common::protocol::ROUTE_START,
            axum::routing::post(|| async {
                (
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    Json(StartError::Failed {
                        message: "mock start failure".to_string(),
                    }),
                )
            }),
        )
        .layer(axum::middleware::map_response(
            |mut resp: axum::response::Response| async move {
                resp.headers_mut().insert(
                    "x-hole-bridge-version",
                    axum::http::HeaderValue::from_static(hole::version::VERSION),
                );
                resp
            },
        ));

    tokio::spawn(async move {
        let stream = listener.accept().await.unwrap();
        let io = hyper_util::rt::TokioIo::new(stream);
        let service = hyper::service::service_fn(move |req: http::Request<Incoming>| {
            let router = router.clone();
            async move {
                use tower::ServiceExt;
                let resp = router.oneshot(req.map(axum::body::Body::new)).await.unwrap();
                Ok::<_, std::convert::Infallible>(resp)
            }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(io, service)
            .await;
    })
}

#[skuld::test]
fn start_500_maps_to_typed_start_failed() {
    rt().block_on(async {
        let path = test_socket_path("err500");
        let _mock = spawn_error_bridge(&path).await;

        let mut client = BridgeClient::connect(&path).await.unwrap();
        let resp = client
            .send(BridgeRequest::Start {
                attempt_id: "id-123".parse().unwrap(),
                on_startup: Some(hole_common::config::StartupBehavior::default()),
                config: hole_common::protocol::ProxyConfig {
                    server: hole_common::config::ServerEntry {
                        id: "id".into(),
                        name: "S".into(),
                        server: "1.2.3.4".into(),
                        server_port: 8388,
                        method: "aes-256-gcm".into(),
                        password: "pw".into(),
                        plugin: None,
                        plugin_opts: None,
                        validation: None,
                    },
                    local_port: 4073,
                    tunnel_mode: hole_common::protocol::TunnelMode::Full,
                    filters: Vec::new(),
                    dns: hole_common::config::DnsConfig {
                        enabled: false,
                        ..hole_common::config::DnsConfig::default()
                    },
                    proxy_socks5: true,
                    proxy_http: false,
                    local_port_http: 4074,
                    diagnostic_plugin_tap: false,
                },
            })
            .await
            .unwrap();
        match resp {
            BridgeResponse::StartFailed(hole_common::protocol::StartError::Failed { message }) => {
                assert!(
                    message.contains("mock start failure"),
                    "expected error message, got: {message}"
                );
            }
            other => panic!("expected StartFailed(Failed), got {other:?}"),
        }
    });
}

#[skuld::test]
fn send_metrics_returns_response() {
    rt().block_on(async {
        let path = test_socket_path("metrics");
        let _mock = spawn_mock_bridge(&path).await;

        let mut client = BridgeClient::connect(&path).await.unwrap();
        let resp = client.send(BridgeRequest::Metrics).await.unwrap();

        assert_eq!(
            resp,
            BridgeResponse::Metrics {
                bytes_in: 1024,
                bytes_out: 512,
                speed_in_bps: 2048,
                speed_out_bps: 1024,
                uptime_secs: 120,
                filter: None,
            }
        );
    });
}

// Version lockstep ====================================================================================================

/// Accept one connection and serve the given router on it.
fn serve_one(listener: hole_bridge::socket::LocalListener, router: axum::Router) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let stream = listener.accept().await.unwrap();
        let io = hyper_util::rt::TokioIo::new(stream);
        let service = hyper::service::service_fn(move |req: http::Request<Incoming>| {
            let router = router.clone();
            async move {
                use tower::ServiceExt;
                let resp = router.oneshot(req.map(axum::body::Body::new)).await.unwrap();
                Ok::<_, std::convert::Infallible>(resp)
            }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(io, service)
            .await;
    })
}

/// Mock serving GET /v1/status. When `version` is `Some`, stamps it on every
/// response via `X-Hole-Bridge-Version`; when `None`, sends no such header
/// (an old bridge predating the stamp). Has no /v1/version route (→ 404).
async fn spawn_status_mock(path: &std::path::Path, version: Option<&'static str>) -> tokio::task::JoinHandle<()> {
    let listener = hole_bridge::socket::LocalListener::bind(path).unwrap();
    let mut router = axum::Router::new().route(
        hole_common::protocol::ROUTE_STATUS,
        axum::routing::get(|| async {
            Json(StatusResponse {
                state: ConnectionState::Stopped,
                uptime_secs: 0,
                error: None,
                invalid_filters: Vec::new(),
                udp_proxy_available: true,
                ipv6_bypass_available: true,
                lockdown_enabled: false,
                cover_presence: CoverPresence::Absent,
                release_unconfirmed: false,
                blocked_until_connected: false,
                settings_revision: hole_common::settings::Revision::absent(),
                folder_repair: hole_common::protocol::FolderRepair::None,
            })
        }),
    );
    if let Some(v) = version {
        router = router.layer(axum::middleware::map_response(
            move |mut resp: axum::response::Response| async move {
                resp.headers_mut()
                    .insert("x-hole-bridge-version", axum::http::HeaderValue::from_static(v));
                resp
            },
        ));
    }
    serve_one(listener, router)
}

#[skuld::test]
fn matching_version_is_ok() {
    rt().block_on(async {
        let path = test_socket_path("ver-match");
        let _m = spawn_status_mock(&path, Some("7.0.0")).await;
        let mut c = BridgeClient::connect_with_version(&path, "7.0.0").await.unwrap();
        assert!(matches!(
            c.send(BridgeRequest::Status).await,
            Ok(BridgeResponse::Status { .. })
        ));
    });
}

#[skuld::test]
fn mismatching_version_is_version_mismatch() {
    rt().block_on(async {
        let path = test_socket_path("ver-mismatch");
        let _m = spawn_status_mock(&path, Some("6.0.0")).await;
        let mut c = BridgeClient::connect_with_version(&path, "7.0.0").await.unwrap();
        assert!(matches!(
            c.send(BridgeRequest::Status).await,
            Err(ClientError::VersionMismatch { .. })
        ));
    });
}

#[skuld::test]
fn absent_version_header_is_version_mismatch() {
    rt().block_on(async {
        let path = test_socket_path("ver-absent");
        let _m = spawn_status_mock(&path, None).await; // old bridge: no header
        let mut c = BridgeClient::connect_with_version(&path, "7.0.0").await.unwrap();
        assert!(matches!(
            c.send(BridgeRequest::Status).await,
            Err(ClientError::VersionMismatch { .. })
        ));
    });
}

/// Mock serving GET /v1/status with a mismatched version header AND a body
/// missing `cover_presence` — a field this client's `StatusResponse` requires.
/// An older bridge's body can lack a required field, so if decoding ran before
/// (or instead of) the version check it would surface as `ReplyError::Undecodable`
/// (a decode failure) and never trigger the version-mismatch self-heal; this
/// pins that the version check runs first.
async fn spawn_version_skewed_incompatible_status_mock(path: &std::path::Path) -> tokio::task::JoinHandle<()> {
    let listener = hole_bridge::socket::LocalListener::bind(path).unwrap();
    let router = axum::Router::new().route(
        hole_common::protocol::ROUTE_STATUS,
        axum::routing::get(|| async {
            (
                [("x-hole-bridge-version", "6.0.0")],
                Json(serde_json::json!({ "state": "stopped", "uptime_secs": 0 })),
            )
        }),
    );
    serve_one(listener, router)
}

#[skuld::test]
fn a_version_skewed_response_is_rejected_before_its_body_is_parsed() {
    rt().block_on(async {
        let path = test_socket_path("ver-skew-body-incompatible");
        let _m = spawn_version_skewed_incompatible_status_mock(&path).await;
        let mut c = BridgeClient::connect_with_version(&path, "7.0.0").await.unwrap();
        assert!(
            matches!(
                c.send(BridgeRequest::Status).await,
                Err(ClientError::VersionMismatch { .. })
            ),
            "a version-mismatched reply must be rejected before its body is decoded, even when the body is \
             missing a field this client version requires"
        );
    });
}

// Typed 4xx client errors =============================================================================================

/// Stamp the bridge version header on every response (so `check_version` passes).
fn stamp_version(router: axum::Router) -> axum::Router {
    router.layer(axum::middleware::map_response(
        |mut resp: axum::response::Response| async move {
            resp.headers_mut().insert(
                "x-hole-bridge-version",
                axum::http::HeaderValue::from_static(hole::version::VERSION),
            );
            resp
        },
    ))
}

/// Mock serving `route` (POST) with a fixed status + `ErrorResponse` body.
async fn spawn_route_error_bridge(
    path: &std::path::Path,
    route: &'static str,
    status: axum::http::StatusCode,
    message: &'static str,
) -> tokio::task::JoinHandle<()> {
    use hole_common::protocol::ErrorResponse;
    let listener = hole_bridge::socket::LocalListener::bind(path).unwrap();
    let router = stamp_version(axum::Router::new().route(
        route,
        axum::routing::post(move || async move {
            (
                status,
                Json(ErrorResponse {
                    message: message.to_string(),
                }),
            )
        }),
    ));
    serve_one(listener, router)
}

/// Drive POST /v1/update-apply against a mock — the update route owns the typed
/// 4xx `ClientError` mappings (`parse_update_error`).
async fn update_against_status(
    path: &std::path::Path,
    status: axum::http::StatusCode,
    message: &'static str,
) -> Result<BridgeResponse, ClientError> {
    let _mock = spawn_route_error_bridge(path, hole_common::protocol::ROUTE_UPDATE_APPLY, status, message).await;
    let mut client = BridgeClient::connect(path).await.unwrap();
    client.send(an_update()).await
}

fn an_update() -> BridgeRequest {
    BridgeRequest::ApplyUpdate {
        payload_path: "/tmp/x.msi".into(),
        target_version: "9.9.9".into(),
        consent: true,
        sha256sums: "sums".into(),
        sha256sums_minisig: "sig".into(),
        asset_name: "x.msi".into(),
        app_dest: None,
    }
}

/// Drive POST /v1/stop against a mock.
async fn stop_against_status(
    path: &std::path::Path,
    status: axum::http::StatusCode,
    message: &'static str,
) -> Result<BridgeResponse, ClientError> {
    let _mock = spawn_route_error_bridge(path, hole_common::protocol::ROUTE_STOP, status, message).await;
    let mut client = BridgeClient::connect(path).await.unwrap();
    client.send(BridgeRequest::Stop).await
}

/// Drive POST /v1/unblock against a mock — `Unblock` has no bespoke error
/// mapping and falls through to the generic `parse_generic_error`: the handler reads no session posture, so there is no distinct
/// "session running" status to map.
async fn unblock_against_status(
    path: &std::path::Path,
    status: axum::http::StatusCode,
    message: &'static str,
) -> Result<BridgeResponse, ClientError> {
    let _mock = spawn_route_error_bridge(path, hole_common::protocol::ROUTE_UNBLOCK, status, message).await;
    let mut client = BridgeClient::connect(path).await.unwrap();
    client.send(BridgeRequest::Unblock { supersedes: Vec::new() }).await
}

#[skuld::test]
fn forbidden_maps_to_consent_required() {
    rt().block_on(async {
        let result = update_against_status(
            &test_socket_path("err403"),
            axum::http::StatusCode::FORBIDDEN,
            "consent is required",
        )
        .await;
        match result {
            Err(ClientError::ConsentRequired { message }) => {
                assert!(message.contains("consent"), "expected consent message, got: {message}");
            }
            other => panic!("expected ConsentRequired, got {other:?}"),
        }
    });
}

#[skuld::test]
fn conflict_maps_to_cutover_in_progress() {
    rt().block_on(async {
        let result = update_against_status(
            &test_socket_path("err409"),
            axum::http::StatusCode::CONFLICT,
            "a cutover is in progress",
        )
        .await;
        match result {
            Err(ClientError::CutoverInProgress { message }) => {
                assert!(message.contains("cutover"), "expected cutover message, got: {message}");
            }
            other => panic!("expected CutoverInProgress, got {other:?}"),
        }
    });
}

#[skuld::test]
fn a_refused_update_keeps_its_reason() {
    let not_newer = UpdateRefusal::NotNewer {
        offered: semver::Version::new(0, 7, 1),
        installed: semver::Version::parse("0.7.2-snapshot+git.0123abc").unwrap(),
    };
    let other_platform = UpdateRefusal::OtherPlatform {
        asset: PlatformKind::DarwinArm64,
        host: Some(PlatformKind::WindowsAmd64),
    };
    for (socket, body, expected) in [
        (
            "err412-version",
            r#"{"reason":"not-newer","offered":"0.7.1","installed":"0.7.2-snapshot+git.0123abc"}"#,
            not_newer,
        ),
        (
            "err412-platform",
            r#"{"reason":"other-platform","asset":"darwin-arm64","host":"windows-amd64"}"#,
            other_platform,
        ),
        (
            "err412-name",
            r#"{"reason":"not-an-archive"}"#,
            UpdateRefusal::NotAnArchive,
        ),
    ] {
        rt().block_on(async {
            match answered_412(&test_socket_path(socket), body).await {
                Err(ClientError::UpdateRefused(refusal)) => assert_eq!(refusal, expected),
                other => panic!("expected {expected:?}, got {other:?}"),
            }
        });
    }
}

/// What an update answered with HTTP 412 and `body` comes to.
async fn answered_412(path: &std::path::Path, body: &'static str) -> Result<BridgeResponse, ClientError> {
    let listener = hole_bridge::socket::LocalListener::bind(path).unwrap();
    let route = axum::routing::post(move || async move { (axum::http::StatusCode::PRECONDITION_FAILED, body) });
    let router = axum::Router::new().route(hole_common::protocol::ROUTE_UPDATE_APPLY, route);
    let _mock = serve_one(listener, stamp_version(router));
    let mut client = BridgeClient::connect(path).await.unwrap();
    client.send(an_update()).await
}

#[skuld::test]
fn a_412_that_names_no_known_refusal_is_an_unusable_reply() {
    for (socket, body) in [
        ("err412-new", r#"{"reason":"something-new"}"#),
        (
            "err412-id",
            r#"{"reason":"other-platform","asset":"plan9-mips","host":null}"#,
        ),
        ("err412-text", "precondition failed"),
    ] {
        rt().block_on(async {
            match answered_412(&test_socket_path(socket), body).await {
                Err(ClientError::UnusableReply(ReplyError::Undecodable(_))) => {}
                other => panic!("{body}: {other:?}"),
            }
        });
    }
}

#[skuld::test]
fn unprocessable_maps_to_payload_verification_failed() {
    rt().block_on(async {
        let result = update_against_status(
            &test_socket_path("err422"),
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "hash mismatch on payload",
        )
        .await;
        match result {
            Err(ClientError::PayloadVerificationFailed { message }) => {
                assert!(message.contains("mismatch"), "expected verify message, got: {message}");
            }
            other => panic!("expected PayloadVerificationFailed, got {other:?}"),
        }
    });
}

#[skuld::test]
fn bad_request_maps_to_invalid_update_destination() {
    rt().block_on(async {
        let result = update_against_status(
            &test_socket_path("err400"),
            axum::http::StatusCode::BAD_REQUEST,
            "the update install destination is invalid",
        )
        .await;
        match result {
            Err(ClientError::InvalidUpdateDestination { message }) => {
                assert!(
                    message.contains("destination"),
                    "expected destination message, got: {message}"
                );
            }
            other => panic!("expected InvalidUpdateDestination, got {other:?}"),
        }
    });
}

#[skuld::test]
fn update_other_4xx_is_an_unusable_reply() {
    rt().block_on(async {
        let result =
            update_against_status(&test_socket_path("err404"), axum::http::StatusCode::NOT_FOUND, "nope").await;
        assert!(
            matches!(
                result,
                Err(ClientError::UnusableReply(ReplyError::UnexpectedStatus(
                    axum::http::StatusCode::NOT_FOUND
                )))
            ),
            "got {result:?}"
        );
    });
}

#[skuld::test]
fn generic_route_5xx_maps_to_error() {
    rt().block_on(async {
        let result = unblock_against_status(
            &test_socket_path("unblock500"),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "unblock boom",
        )
        .await
        .unwrap();
        match result {
            BridgeResponse::Error { message } => assert!(message.contains("unblock boom"), "got {message}"),
            other => panic!("expected Error, got {other:?}"),
        }
    });
}

#[skuld::test]
fn a_stop_that_left_something_answers_with_what_it_left() {
    use hole_common::protocol::{Leftover, StopError};
    rt().block_on(async {
        let path = test_socket_path("stop-incomplete");
        let listener = hole_bridge::socket::LocalListener::bind(&path).unwrap();
        let answer = || async {
            let left = vec![Leftover::Routes, Leftover::Cover];
            let status = axum::http::StatusCode::INTERNAL_SERVER_ERROR;
            (status, Json(StopError::Incomplete { left }))
        };
        let router = axum::Router::new().route(hole_common::protocol::ROUTE_STOP, axum::routing::post(answer));
        let _mock = serve_one(listener, stamp_version(router));
        let mut client = BridgeClient::connect(&path).await.unwrap();
        assert_eq!(
            client.send(BridgeRequest::Stop).await.unwrap(),
            BridgeResponse::StopFailed(StopError::Incomplete {
                left: vec![Leftover::Routes, Leftover::Cover]
            })
        );
    });
}

#[skuld::test]
fn a_stop_500_the_app_cannot_read_is_a_stop_that_did_not_finish() {
    rt().block_on(async {
        let status = axum::http::StatusCode::INTERNAL_SERVER_ERROR;
        let result = stop_against_status(&test_socket_path("stop500"), status, "no kind").await;
        assert_eq!(
            result.unwrap(),
            BridgeResponse::StopFailed(hole_common::protocol::StopError::Failed {
                message: "unknown error".into()
            })
        );
    });
}

#[skuld::test]
fn stop_4xx_is_an_unusable_reply() {
    rt().block_on(async {
        // A non-Start, non-update route must NOT inherit the update 4xx mappings.
        let result = stop_against_status(&test_socket_path("stop409"), axum::http::StatusCode::CONFLICT, "nope").await;
        assert!(
            matches!(
                result,
                Err(ClientError::UnusableReply(ReplyError::UnexpectedStatus(
                    axum::http::StatusCode::CONFLICT
                )))
            ),
            "got {result:?}"
        );
    });
}

#[skuld::test]
fn unblock_200_maps_to_ack() {
    rt().block_on(async {
        let result = unblock_against_status(&test_socket_path("unblock200"), axum::http::StatusCode::OK, "").await;
        assert!(matches!(result, Ok(BridgeResponse::Ack)), "got {result:?}");
    });
}

#[skuld::test]
fn unblock_409_is_an_unusable_reply() {
    rt().block_on(async {
        // The handler reads no session posture, so the bridge
        // never answers Unblock with a 409 in the first place; but if it
        // ever did, Unblock must not special-case it — same as `Stop`.
        let result = unblock_against_status(
            &test_socket_path("unblock409"),
            axum::http::StatusCode::CONFLICT,
            "nope",
        )
        .await;
        assert!(
            matches!(
                result,
                Err(ClientError::UnusableReply(ReplyError::UnexpectedStatus(
                    axum::http::StatusCode::CONFLICT
                )))
            ),
            "got {result:?}"
        );
    });
}

#[skuld::test]
fn unblock_500_maps_to_error() {
    rt().block_on(async {
        let result = unblock_against_status(
            &test_socket_path("unblock500"),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "unblock boom",
        )
        .await
        .unwrap();
        match result {
            BridgeResponse::Error { message } => assert!(message.contains("unblock boom"), "got {message}"),
            other => panic!("expected Error, got {other:?}"),
        }
    });
}

/// What `request` gets from a bridge that answers the settings route with `status` and `body`.
async fn settings_against(
    path: &std::path::Path,
    request: BridgeRequest,
    status: axum::http::StatusCode,
    body: String,
) -> Result<BridgeResponse, ClientError> {
    let listener = hole_bridge::socket::LocalListener::bind(path).unwrap();
    let answer = move || async move { (status, body) };
    let method = match &request {
        BridgeRequest::GetSettings => axum::routing::get(answer),
        BridgeRequest::ChangeSettings(sent) => {
            let sent = sent.clone();
            axum::routing::post(
                move |axum::Json(got): axum::Json<hole_common::settings::SettingsChange>| {
                    assert_eq!(got, sent);
                    answer()
                },
            )
        }
        _ => panic!("not a settings request"),
    };
    let router = stamp_version(axum::Router::new().route(hole_common::protocol::ROUTE_SETTINGS, method));
    let _bridge = serve_one(listener, router);
    BridgeClient::connect(path).await.unwrap().send(request).await
}

fn a_change() -> BridgeRequest {
    BridgeRequest::ChangeSettings(hole_common::settings::SettingsChange::SetProxyHttp(true))
}

#[skuld::test]
fn both_settings_requests_answer_the_settings() {
    use hole_common::settings::{Revision, SettingsView, SystemSettings};
    // Over `MAX_RESPONSE_SIZE`: a settings answer has no size limit.
    let large = SystemSettings {
        selected_server: Some("x".repeat(MAX_RESPONSE_SIZE + 1)),
        ..SystemSettings::default()
    };
    rt().block_on(async {
        let views = [
            SettingsView::of(&Revision::absent(), &SystemSettings::default()),
            SettingsView::unreadable(),
            SettingsView::of(&Revision::fresh(), &large),
        ];
        for (i, view) in views.into_iter().enumerate() {
            for (name, request) in [("get", BridgeRequest::GetSettings), ("change", a_change())] {
                let path = test_socket_path(&format!("settings-{name}-{i}"));
                let body = serde_json::to_string(&view).unwrap();
                let answer = settings_against(&path, request, axum::http::StatusCode::OK, body).await;
                assert_eq!(answer.unwrap(), BridgeResponse::Settings(view.clone()), "{name}");
            }
        }
    });
}

#[skuld::test]
fn a_refused_settings_change_and_one_not_stored_are_told_apart() {
    use axum::http::StatusCode;
    rt().block_on(async {
        let body = |message: &str| serde_json::json!({ "message": message }).to_string();

        let path = test_socket_path("settings-400");
        let refused = settings_against(&path, a_change(), StatusCode::BAD_REQUEST, body("bad plugin")).await;
        assert!(
            matches!(&refused, Err(ClientError::ChangeRejected { message }) if message == "bad plugin"),
            "got {refused:?}"
        );

        let path = test_socket_path("settings-500");
        let failed = settings_against(&path, a_change(), StatusCode::INTERNAL_SERVER_ERROR, body("not saved")).await;
        assert!(
            matches!(&failed, Ok(BridgeResponse::Error { message }) if message == "not saved"),
            "got {failed:?}"
        );
    });
}

/// Drive POST /v1/refresh-access against a mock. Like `Unblock` it has no bespoke error mapping.
async fn refresh_access_against_status(
    path: &std::path::Path,
    status: axum::http::StatusCode,
    message: &'static str,
) -> Result<BridgeResponse, ClientError> {
    let _mock = spawn_route_error_bridge(path, hole_common::protocol::ROUTE_REFRESH_ACCESS, status, message).await;
    let mut client = BridgeClient::connect(path).await.unwrap();
    client.send(BridgeRequest::RefreshAccess).await
}

#[skuld::test]
fn refresh_access_200_maps_to_ack() {
    rt().block_on(async {
        let result =
            refresh_access_against_status(&test_socket_path("refresh200"), axum::http::StatusCode::OK, "").await;
        assert!(matches!(result, Ok(BridgeResponse::Ack)), "got {result:?}");
    });
}

#[skuld::test]
fn refresh_access_500_maps_to_error() {
    rt().block_on(async {
        let result = refresh_access_against_status(
            &test_socket_path("refresh500"),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "refresh boom",
        )
        .await
        .unwrap();
        match result {
            BridgeResponse::Error { message } => assert!(message.contains("refresh boom"), "got {message}"),
            other => panic!("expected Error, got {other:?}"),
        }
    });
}

// Typed Start error path ==============================================================================================

/// Mock serving POST /start with a raw (status, body) pair.
async fn spawn_start_raw(
    path: &std::path::Path,
    status: axum::http::StatusCode,
    body: String,
) -> tokio::task::JoinHandle<()> {
    let listener = hole_bridge::socket::LocalListener::bind(path).unwrap();
    let router = stamp_version(axum::Router::new().route(
        hole_common::protocol::ROUTE_START,
        axum::routing::post(move || async move { (status, body) }),
    ));
    serve_one(listener, router)
}

async fn start_raw(
    path: &std::path::Path,
    status: axum::http::StatusCode,
    body: &str,
) -> Result<BridgeResponse, ClientError> {
    let _m = spawn_start_raw(path, status, body.to_string()).await;
    let mut c = BridgeClient::connect(path).await.unwrap();
    c.send(BridgeRequest::Start {
        config: hole_common::protocol::ProxyConfig::default(),
        attempt_id: "a".parse().unwrap(),
        on_startup: Some(hole_common::config::StartupBehavior::default()),
    })
    .await
}

#[skuld::test]
fn start_409_maps_to_concurrent_start() {
    rt().block_on(async {
        let r = start_raw(
            &test_socket_path("s409"),
            axum::http::StatusCode::CONFLICT,
            r#"{"message":"start already in progress"}"#,
        )
        .await;
        assert!(matches!(r, Err(ClientError::ConcurrentStart)), "got {r:?}");
    });
}

#[skuld::test]
fn start_500_typed_body_parses() {
    rt().block_on(async {
        let r = start_raw(
            &test_socket_path("s500t"),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            r#"{"kind":"network_blocked"}"#,
        )
        .await
        .unwrap();
        assert_eq!(
            r,
            BridgeResponse::StartFailed(hole_common::protocol::StartError::NetworkBlocked)
        );
    });
}

#[skuld::test]
fn start_500_unparseable_body_falls_back() {
    rt().block_on(async {
        let r = start_raw(
            &test_socket_path("s500j"),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "not json",
        )
        .await
        .unwrap();
        assert_eq!(
            r,
            BridgeResponse::StartFailed(hole_common::protocol::StartError::Failed {
                message: "unknown error".into()
            })
        );
    });
}

#[skuld::test]
fn start_500_oversized_body_is_read_failure() {
    rt().block_on(async {
        let r = start_raw(
            &test_socket_path("s500big"),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            &"x".repeat(2 * 1024 * 1024),
        )
        .await
        .unwrap();
        assert_eq!(
            r,
            BridgeResponse::StartFailed(hole_common::protocol::StartError::Failed {
                message: "failed to read error response".into()
            })
        );
    });
}

#[skuld::test]
fn start_unexpected_status_is_an_unusable_reply() {
    rt().block_on(async {
        // A framework status (e.g. a body-limit 413) is NOT a typed StartError.
        let r = start_raw(
            &test_socket_path("s413"),
            axum::http::StatusCode::PAYLOAD_TOO_LARGE,
            "length limit exceeded",
        )
        .await;
        assert!(
            matches!(
                r,
                Err(ClientError::UnusableReply(ReplyError::UnexpectedStatus(
                    axum::http::StatusCode::PAYLOAD_TOO_LARGE
                )))
            ),
            "got {r:?}"
        );
    });
}

#[skuld::test]
fn send_diagnostics_returns_response() {
    rt().block_on(async {
        let path = test_socket_path("diagnostics");
        let _mock = spawn_mock_bridge(&path).await;

        let mut client = BridgeClient::connect(&path).await.unwrap();
        let resp = client.send(BridgeRequest::Diagnostics).await.unwrap();

        assert_eq!(
            resp,
            BridgeResponse::Diagnostics {
                app: "ok".to_string(),
                bridge: "ok".to_string(),
                network: "ok".to_string(),
                vpn_server: "ok".to_string(),
                internet: "ok".to_string(),
            }
        );
    });
}
