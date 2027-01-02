// IPC client to hole-bridge — HTTP/1.1 over local Unix domain socket.

use bytes::Bytes;
use hole_common::edition::Edition;
use hole_common::protocol::{
    BridgeRequest, BridgeResponse, DiagnosticsResponse, ErrorResponse, LockdownRequest, MetricsResponse, StartError,
    StatusResponse, StopError, StopRequest, TestServerResponse, UnblockRequest, UpdateApplyRequest, ROUTE_DIAGNOSTICS,
    ROUTE_LOCKDOWN, ROUTE_METRICS, ROUTE_REFRESH_ACCESS, ROUTE_SETTINGS, ROUTE_START, ROUTE_STATUS, ROUTE_STOP,
    ROUTE_TEST_SERVER, ROUTE_UNBLOCK, ROUTE_UPDATE_APPLY, SUPERSEDED_HEADER,
};
use hole_common::settings::SettingsView;
use hole_common::update_asset::UpdateRefusal;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use std::path::Path;
use thiserror::Error;
use tracing::{debug, warn};

use crate::bridge_state::ServiceState;

const MAX_RESPONSE_SIZE: usize = 1024 * 1024;

// Errors ==============================================================================================================

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("permission denied: insufficient privileges to connect to the Hole bridge")]
    PermissionDenied,
    /// The service does not run, as far as this state of it says. Nothing was sent.
    #[error("{}", .0.unavailable_text())]
    Unavailable(ServiceState),
    /// The service does not run, and this account may not start it. Nothing was sent.
    #[error("Hole's service is not running, and your account may not start it")]
    StartRefused,
    #[error("connection error: {0}")]
    Connection(#[source] std::io::Error),
    /// The request could not be built, so nothing reached the bridge.
    #[error("the request to the Hole bridge could not be built")]
    NotSent(#[source] RequestError),
    /// The connection had closed before the request was written to it, so nothing reached the bridge on it.
    #[error("the connection to the Hole bridge had closed before the request was sent")]
    Closed(#[source] hyper::Error),
    /// The HTTP exchange with the bridge broke off: the connection closed or failed before a whole answer arrived.
    #[error("transport error")]
    Transport(#[source] hyper::Error),
    /// A reply arrived that this client cannot use.
    #[error("the Hole bridge sent a reply this client cannot use")]
    UnusableReply(#[source] ReplyError),
    /// The bridge reported a different version than ours (or, when `bridge`
    /// is `None`, sent no version header — an old bridge predating the
    /// stamp). Path-free by construction so it can never leak PII to a toast.
    #[error("version mismatch: the Hole bridge is a different version")]
    VersionMismatch { bridge: Option<String> },
    /// The bridge rejected the update because consent was not granted (403).
    #[error("the update requires your consent before it can be applied")]
    ConsentRequired { message: String },
    /// The bridge rejected the update because a cutover is already running (409).
    #[error("an update is already in progress")]
    CutoverInProgress { message: String },
    /// The bridge re-verified the downloaded payload and it failed the
    /// minisign/SHA-256 check (422) — corruption or tamper.
    #[error("the downloaded update could not be verified and was not applied")]
    PayloadVerificationFailed { message: String },
    /// The bridge does not take the update's archive (412).
    #[error("the bridge refused the update")]
    UpdateRefused(#[source] UpdateRefusal),
    /// The bridge rejected the update's install destination (400) — an invalid
    /// `.app` swap target or a volume that cannot atomically swap. Distinct from
    /// a payload-bytes failure so the user is not told the download is corrupt.
    #[error("the update install destination is invalid")]
    InvalidUpdateDestination { message: String },
    /// The bridge rejected a start because another is already in flight (409).
    #[error("a start is already in progress")]
    ConcurrentStart,
    /// The bridge refused a change to the settings (400), and stored nothing.
    #[error("the settings change was refused: {message}")]
    ChangeRejected { message: String },
    /// What the person asked for next took this request back before [`BridgeLink`](crate::state::BridgeLink) sent it.
    #[error("the request was taken back before it was sent")]
    WithdrawnUnsent,
    /// The bridge refused this request (409): it came after an Unblock that named it.
    #[error("Unblock Network was asked for after this request")]
    Withdrawn,
}

impl ClientError {
    /// Whether the bridge took part in the exchange: it accepted the connection and the request reached it.
    pub fn reached_bridge(&self) -> bool {
        match self {
            Self::PermissionDenied => false,
            Self::Unavailable(_) => false,
            Self::StartRefused => false,
            Self::Connection(_) => false,
            Self::NotSent(_) => false,
            Self::Closed(_) => false,
            Self::Transport(_) => false,
            Self::UnusableReply(_) => true,
            Self::VersionMismatch { .. } => true,
            Self::ConsentRequired { .. } => true,
            Self::CutoverInProgress { .. } => true,
            Self::PayloadVerificationFailed { .. } => true,
            Self::UpdateRefused(_) => true,
            Self::InvalidUpdateDestination { .. } => true,
            Self::ConcurrentStart => true,
            Self::ChangeRejected { .. } => true,
            Self::WithdrawnUnsent => false,
            Self::Withdrawn => true,
        }
    }

    /// Whether it is known that no bridge was there to send the request to.
    pub fn is_without_a_service(&self) -> bool {
        match self {
            Self::PermissionDenied => false,
            Self::Unavailable(state) => state.is_without_a_bridge(),
            Self::StartRefused => true,
            Self::Connection(_) => false,
            Self::NotSent(_) => false,
            Self::Closed(_) => false,
            Self::Transport(_) => false,
            Self::UnusableReply(_) => false,
            Self::VersionMismatch { .. } => false,
            Self::ConsentRequired { .. } => false,
            Self::CutoverInProgress { .. } => false,
            Self::PayloadVerificationFailed { .. } => false,
            Self::UpdateRefused(_) => false,
            Self::InvalidUpdateDestination { .. } => false,
            Self::ConcurrentStart => false,
            Self::ChangeRejected { .. } => false,
            Self::WithdrawnUnsent => false,
            Self::Withdrawn => false,
        }
    }

    /// How far the request came, if it has no usable answer. `None` for an answer, and for a request that was taken back.
    pub fn send_failure(&self) -> Option<SendFailureKind> {
        match self {
            Self::PermissionDenied => Some(SendFailureKind::NotReached),
            Self::Unavailable(_) => Some(SendFailureKind::NotReached),
            Self::StartRefused => Some(SendFailureKind::NotReached),
            Self::Connection(_) => Some(SendFailureKind::NotReached),
            Self::NotSent(_) => Some(SendFailureKind::NotSent),
            Self::Closed(_) => Some(SendFailureKind::NotReached),
            Self::Transport(_) => Some(SendFailureKind::Unanswered),
            Self::UnusableReply(_) => Some(SendFailureKind::UnusableAnswer),
            Self::VersionMismatch { .. } => Some(SendFailureKind::UnusableAnswer),
            Self::ConsentRequired { .. } => None,
            Self::CutoverInProgress { .. } => None,
            Self::PayloadVerificationFailed { .. } => None,
            Self::UpdateRefused(_) => None,
            Self::InvalidUpdateDestination { .. } => None,
            Self::ConcurrentStart => None,
            Self::ChangeRejected { .. } => None,
            Self::WithdrawnUnsent => None,
            Self::Withdrawn => None,
        }
    }
}

/// How far a request came that has no usable answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendFailureKind {
    /// The bridge could not be reached, or did not admit the sender.
    NotReached,
    /// There was nothing that could be sent.
    NotSent,
    /// It was written, and nothing says that it was read.
    Unanswered,
    /// The bridge answered, and the answer cannot be used.
    UnusableAnswer,
}

/// Why a request could not be built.
#[derive(Debug, Error)]
pub enum RequestError {
    #[error("could not encode the request body")]
    Encode(#[source] serde_json::Error),
    #[error("could not build the HTTP request")]
    Build(#[source] http::Error),
}

/// Why a reply that arrived could not be used.
#[derive(Debug, Error)]
pub enum ReplyError {
    #[error("unexpected HTTP status {0}")]
    UnexpectedStatus(http::StatusCode),
    #[error("could not decode the reply body")]
    Undecodable(#[source] serde_json::Error),
    #[error("the reply body is over the size limit")]
    OverLimit(#[source] http_body_util::LengthLimitError),
}

// Client ==============================================================================================================

/// IPC client that connects to the bridge's local socket and speaks HTTP/1.1.
pub struct BridgeClient {
    sender: http1::SendRequest<Full<Bytes>>,
    /// Background task driving the HTTP/1.1 connection. Aborted on drop.
    conn_task: tokio::task::JoinHandle<()>,
    /// Our own build version, compared against the bridge's
    /// `X-Hole-Bridge-Version` on every response.
    own_version: String,
    superseded: Vec<Edition>,
}

impl Drop for BridgeClient {
    fn drop(&mut self) {
        // abort() is safe from any context — it sets a non-blocking cancellation flag.
        self.conn_task.abort();
    }
}

impl BridgeClient {
    /// Connect to the bridge at the given Unix domain socket path, comparing
    /// the bridge's version against our own `HOLE_VERSION`.
    pub async fn connect(path: &Path) -> Result<Self, ClientError> {
        Self::connect_with_version(path, hole::version::VERSION).await
    }

    /// Like [`connect`](Self::connect) but with an explicit own-version — the
    /// value matched against the bridge's `X-Hole-Bridge-Version`. Tests use
    /// this to drive matched / mismatched version pairs.
    pub async fn connect_with_version(path: &Path, own_version: &str) -> Result<Self, ClientError> {
        let stream = hole_bridge::socket::LocalStream::connect(path)
            .await
            .map_err(map_connect_error)?;
        Self::handshake(stream, own_version.to_owned()).await
    }

    /// Perform HTTP/1.1 handshake over a connected stream.
    async fn handshake<S>(stream: S, own_version: String) -> Result<Self, ClientError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let io = TokioIo::new(stream);
        let (sender, conn) = http1::handshake(io).await.map_err(ClientError::Transport)?;
        let conn_task = tokio::spawn(async move {
            if let Err(e) = conn.await {
                debug!(error = &e as &dyn std::error::Error, "HTTP client connection ended");
            }
        });
        Ok(Self {
            sender,
            conn_task,
            own_version,
            superseded: Vec::new(),
        })
    }

    /// The editions of the public status that the last answer names ([`SUPERSEDED_HEADER`]). One of them may still be
    /// read after that answer, and is from before it.
    pub fn superseded(&self) -> &[Edition] {
        &self.superseded
    }

    /// Send a request and wait for the response.
    ///
    /// Maps `BridgeRequest` variants to HTTP endpoints, and HTTP responses
    /// back to `BridgeResponse`.
    pub async fn send(&mut self, req: BridgeRequest) -> Result<BridgeResponse, ClientError> {
        match req {
            BridgeRequest::Status => {
                let resp = self.http_get(ROUTE_STATUS).await?;
                if resp.status().is_success() {
                    let body = read_body(resp).await?;
                    let status: StatusResponse = serde_json::from_slice(&body).map_err(undecodable)?;
                    Ok(BridgeResponse::Status {
                        state: status.state,
                        uptime_secs: status.uptime_secs,
                        error: status.error,
                        startup_choice_pending: status.startup_choice_pending,
                        invalid_filters: status.invalid_filters,
                        udp_proxy_available: status.udp_proxy_available,
                        ipv6_bypass_available: status.ipv6_bypass_available,
                        lockdown_enabled: status.lockdown_enabled,
                        standing_cover_expected: status.standing_cover_expected,
                        cover_presence: status.cover_presence,
                        release_unconfirmed: status.release_unconfirmed,
                        blocked_until_connected: status.blocked_until_connected,
                        settings_revision: status.settings_revision,
                        folder_repair: status.folder_repair,
                    })
                } else {
                    parse_generic_error(resp).await
                }
            }
            BridgeRequest::Start { source, attempt_id } => {
                let body = serde_json::to_vec(&source).map_err(encode_failed)?;
                let resp = self
                    .http_post(ROUTE_START, body, &[("x-hole-attempt-id", attempt_id.as_str())])
                    .await?;
                if resp.status().is_success() {
                    Ok(BridgeResponse::Ack)
                } else if resp.status() == http::StatusCode::CONFLICT {
                    Err(ClientError::ConcurrentStart)
                } else if resp.status().is_server_error() {
                    let failed = |message| StartError::Failed { message }.not_tried_again();
                    Ok(BridgeResponse::StartFailed(parse_typed_error(resp, failed).await))
                } else {
                    Err(ClientError::UnusableReply(ReplyError::UnexpectedStatus(resp.status())))
                }
            }
            BridgeRequest::Stop { supersedes } => {
                let body = serde_json::to_vec(&StopRequest { supersedes }).map_err(encode_failed)?;
                let resp = self.http_post(ROUTE_STOP, body, &[]).await?;
                if resp.status().is_success() {
                    Ok(BridgeResponse::Ack)
                } else if resp.status().is_server_error() {
                    let failed = |message| StopError::Failed { message };
                    Ok(BridgeResponse::StopFailed(parse_typed_error(resp, failed).await))
                } else {
                    Err(ClientError::UnusableReply(ReplyError::UnexpectedStatus(resp.status())))
                }
            }
            BridgeRequest::Metrics => {
                let resp = self.http_get(ROUTE_METRICS).await?;
                if resp.status().is_success() {
                    let body = read_body(resp).await?;
                    let metrics: MetricsResponse = serde_json::from_slice(&body).map_err(undecodable)?;
                    Ok(BridgeResponse::Metrics {
                        bytes_in: metrics.bytes_in,
                        bytes_out: metrics.bytes_out,
                        speed_in_bps: metrics.speed_in_bps,
                        speed_out_bps: metrics.speed_out_bps,
                        uptime_secs: metrics.uptime_secs,
                        filter: metrics.filter,
                    })
                } else {
                    parse_generic_error(resp).await
                }
            }
            BridgeRequest::Diagnostics => {
                let resp = self.http_get(ROUTE_DIAGNOSTICS).await?;
                if resp.status().is_success() {
                    let body = read_body(resp).await?;
                    let diag: DiagnosticsResponse = serde_json::from_slice(&body).map_err(undecodable)?;
                    Ok(BridgeResponse::Diagnostics {
                        app: diag.app,
                        bridge: diag.bridge,
                        network: diag.network,
                        vpn_server: diag.vpn_server,
                        internet: diag.internet,
                    })
                } else {
                    parse_generic_error(resp).await
                }
            }
            BridgeRequest::TestServer { target } => {
                let body = serde_json::to_vec(&target).map_err(encode_failed)?;
                let resp = self.http_post(ROUTE_TEST_SERVER, body, &[]).await?;
                if resp.status().is_success() {
                    let body = read_body(resp).await?;
                    let parsed: TestServerResponse = serde_json::from_slice(&body).map_err(undecodable)?;
                    Ok(BridgeResponse::TestServerResult {
                        outcome: parsed.outcome,
                    })
                } else {
                    parse_generic_error(resp).await
                }
            }
            BridgeRequest::LockdownOn { attempt_id } => {
                let headers = [("x-hole-attempt-id", attempt_id.as_str())];
                self.set_lockdown(true, &headers).await
            }
            BridgeRequest::LockdownOff => self.set_lockdown(false, &[]).await,
            BridgeRequest::GetSettings => {
                let resp = self.http_get(ROUTE_SETTINGS).await?;
                if resp.status().is_success() {
                    parse_settings(resp).await
                } else {
                    parse_generic_error(resp).await
                }
            }
            BridgeRequest::ChangeSettings(change) => {
                let body = serde_json::to_vec(&change).map_err(encode_failed)?;
                let resp = self.http_post(ROUTE_SETTINGS, body, &[]).await?;
                if resp.status().is_success() {
                    parse_settings(resp).await
                } else if resp.status() == http::StatusCode::BAD_REQUEST {
                    Err(ClientError::ChangeRejected {
                        message: error_message(resp).await,
                    })
                } else {
                    parse_generic_error(resp).await
                }
            }
            BridgeRequest::Unblock { supersedes } => {
                let body = serde_json::to_vec(&UnblockRequest { supersedes }).map_err(encode_failed)?;
                let resp = self.http_post(ROUTE_UNBLOCK, body, &[]).await?;
                if resp.status().is_success() {
                    Ok(BridgeResponse::Ack)
                } else {
                    parse_generic_error(resp).await
                }
            }
            BridgeRequest::RefreshAccess => {
                let resp = self.http_post(ROUTE_REFRESH_ACCESS, Vec::new(), &[]).await?;
                if resp.status().is_success() {
                    Ok(BridgeResponse::Ack)
                } else {
                    parse_generic_error(resp).await
                }
            }
            BridgeRequest::ApplyUpdate {
                payload_path,
                target_version,
                consent,
                sha256sums,
                sha256sums_minisig,
                asset_name,
                app_dest,
            } => {
                let body = serde_json::to_vec(&UpdateApplyRequest {
                    payload_path: payload_path.to_string_lossy().into_owned(),
                    target_version,
                    consent,
                    sha256sums,
                    sha256sums_minisig,
                    asset_name,
                    app_dest,
                })
                .map_err(encode_failed)?;
                let resp = self.http_post(ROUTE_UPDATE_APPLY, body, &[]).await?;
                if resp.status().is_success() {
                    Ok(BridgeResponse::Ack)
                } else {
                    parse_update_error(resp).await
                }
            }
        }
    }

    /// GET that validates the bridge's version header before returning, so
    /// every `send` arm refuses to operate a mismatched bridge.
    async fn http_get(&mut self, path: &str) -> Result<http::Response<hyper::body::Incoming>, ClientError> {
        let resp = self.http_get_unchecked(path).await?;
        self.check_version(&resp)?;
        Ok(resp)
    }

    async fn set_lockdown(&mut self, enabled: bool, headers: &[(&str, &str)]) -> Result<BridgeResponse, ClientError> {
        let body = serde_json::to_vec(&LockdownRequest { enabled }).map_err(encode_failed)?;
        let resp = self.http_post(ROUTE_LOCKDOWN, body, headers).await?;
        if resp.status().is_success() {
            Ok(BridgeResponse::Ack)
        } else if resp.status() == http::StatusCode::CONFLICT {
            Err(ClientError::Withdrawn)
        } else {
            parse_generic_error(resp).await
        }
    }

    /// POST counterpart to [`http_get`](Self::http_get). `headers` are attached
    /// verbatim; the transport is otherwise header-agnostic — each `send` arm
    /// supplies the per-request headers it needs (Start/LockdownOn the
    /// `X-Hole-Attempt-Id`).
    async fn http_post(
        &mut self,
        path: &str,
        body: Vec<u8>,
        headers: &[(&str, &str)],
    ) -> Result<http::Response<hyper::body::Incoming>, ClientError> {
        let resp = self.http_post_unchecked(path, body, headers).await?;
        self.check_version(&resp)?;
        Ok(resp)
    }

    async fn http_get_unchecked(&mut self, path: &str) -> Result<http::Response<hyper::body::Incoming>, ClientError> {
        let req = http::Request::builder()
            .method("GET")
            .uri(path)
            .header("host", "localhost")
            .body(Full::new(Bytes::new()))
            .map_err(|e| ClientError::NotSent(RequestError::Build(e)))?;
        self.exchange(req).await
    }

    async fn http_post_unchecked(
        &mut self,
        path: &str,
        body: Vec<u8>,
        headers: &[(&str, &str)],
    ) -> Result<http::Response<hyper::body::Incoming>, ClientError> {
        let mut builder = http::Request::builder()
            .method("POST")
            .uri(path)
            .header("host", "localhost")
            .header("content-type", "application/json");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let req = builder
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| ClientError::NotSent(RequestError::Build(e)))?;
        self.exchange(req).await
    }

    /// Send `req` on the connection. A request hyper hands back unwritten is [`ClientError::Closed`]; once written, a
    /// failure is [`ClientError::Transport`].
    async fn exchange(
        &mut self,
        req: http::Request<Full<Bytes>>,
    ) -> Result<http::Response<hyper::body::Incoming>, ClientError> {
        self.superseded.clear();
        self.sender.ready().await.map_err(ClientError::Closed)?;
        let sent = self.sender.try_send_request(req).await;
        let resp = sent.map_err(|mut e| match e.take_message() {
            Some(_unsent) => ClientError::Closed(e.into_error()),
            None => ClientError::Transport(e.into_error()),
        })?;
        self.superseded = superseded_by(resp.headers());
        Ok(resp)
    }

    /// Compare the bridge's stamped version against ours. An absent header
    /// means an old bridge predating the stamp ⇒ treated as a mismatch.
    fn check_version(&self, resp: &http::Response<hyper::body::Incoming>) -> Result<(), ClientError> {
        let bridge = resp
            .headers()
            .get("x-hole-bridge-version")
            .and_then(|v| v.to_str().ok());
        if bridge == Some(self.own_version.as_str()) {
            Ok(())
        } else {
            Err(ClientError::VersionMismatch {
                bridge: bridge.map(str::to_owned),
            })
        }
    }
}

// Helpers =============================================================================================================

fn map_connect_error(e: std::io::Error) -> ClientError {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        ClientError::PermissionDenied
    } else {
        ClientError::Connection(e)
    }
}

fn encode_failed(e: serde_json::Error) -> ClientError {
    ClientError::NotSent(RequestError::Encode(e))
}

fn undecodable(e: serde_json::Error) -> ClientError {
    ClientError::UnusableReply(ReplyError::Undecodable(e))
}

/// Read the response body, up to [`MAX_RESPONSE_SIZE`].
async fn read_body(resp: http::Response<hyper::body::Incoming>) -> Result<Bytes, ClientError> {
    read_body_up_to(resp, MAX_RESPONSE_SIZE).await
}

async fn read_body_up_to(resp: http::Response<hyper::body::Incoming>, limit: usize) -> Result<Bytes, ClientError> {
    let limited = http_body_util::Limited::new(resp.into_body(), limit);
    limited
        .collect()
        .await
        .map(|c| c.to_bytes())
        .map_err(|e| match e.downcast::<hyper::Error>() {
            Ok(transport) => ClientError::Transport(*transport),
            Err(e) => match e.downcast::<http_body_util::LengthLimitError>() {
                Ok(over_limit) => ClientError::UnusableReply(ReplyError::OverLimit(*over_limit)),
                Err(other) => unreachable!("`Limited` over `Incoming` raises only these two errors: {other}"),
            },
        })
}

/// The settings in the 200 of either settings request. No size limit: the settings have none.
async fn parse_settings(resp: http::Response<hyper::body::Incoming>) -> Result<BridgeResponse, ClientError> {
    let body = read_body_up_to(resp, usize::MAX).await?;
    let view: SettingsView = serde_json::from_slice(&body).map_err(undecodable)?;
    Ok(BridgeResponse::Settings(view))
}

/// Map a non-success response on the **update-apply** route to a typed error. Its
/// 4xx statuses are update-specific (consent / cutover / archive / payload / destination);
/// 5xx is a generic operational error; any other status is an unusable reply. Only
/// `ApplyUpdate` uses this — other routes use [`parse_generic_error`], the Start
/// route has its own bespoke mapping (see the `Start` arm).
async fn parse_update_error(resp: http::Response<hyper::body::Incoming>) -> Result<BridgeResponse, ClientError> {
    let status = resp.status();
    if status == http::StatusCode::FORBIDDEN {
        return Err(ClientError::ConsentRequired {
            message: error_message(resp).await,
        });
    }
    if status == http::StatusCode::CONFLICT {
        return Err(ClientError::CutoverInProgress {
            message: error_message(resp).await,
        });
    }
    if status == http::StatusCode::PRECONDITION_FAILED {
        let body = read_body(resp).await?;
        let refusal = serde_json::from_slice(&body).map_err(undecodable)?;
        return Err(ClientError::UpdateRefused(refusal));
    }
    if status == http::StatusCode::UNPROCESSABLE_ENTITY {
        return Err(ClientError::PayloadVerificationFailed {
            message: error_message(resp).await,
        });
    }
    if status == http::StatusCode::BAD_REQUEST {
        return Err(ClientError::InvalidUpdateDestination {
            message: error_message(resp).await,
        });
    }
    parse_generic_error(resp).await
}

/// Map a non-success response on a non-Start, non-update route: 5xx →
/// `BridgeResponse::Error`; any other status → an unusable reply.
async fn parse_generic_error(resp: http::Response<hyper::body::Incoming>) -> Result<BridgeResponse, ClientError> {
    let status = resp.status();
    if status.is_server_error() {
        Ok(BridgeResponse::Error {
            message: error_message(resp).await,
        })
    } else {
        Err(ClientError::UnusableReply(ReplyError::UnexpectedStatus(status)))
    }
}

/// Read the typed error of a 500, with distinct warn-logged fallbacks, made by `failed`, for a read failure vs an
/// unparseable body (an unparseable body is a same-build contract breach — logged, never panics).
async fn parse_typed_error<E: serde::de::DeserializeOwned>(
    resp: http::Response<hyper::body::Incoming>,
    failed: impl FnOnce(String) -> E,
) -> E {
    match read_body(resp).await {
        Ok(body) => serde_json::from_slice(&body).unwrap_or_else(|e| {
            let preview = String::from_utf8_lossy(&body[..body.len().min(256)]).into_owned();
            warn!(error = &e as &dyn std::error::Error, body = %preview, "unparseable typed error body (same-build contract breach)");
            failed("unknown error".to_string())
        }),
        Err(e) => {
            warn!(error = &e as &dyn std::error::Error, "failed to read a typed error body");
            failed("failed to read error response".to_string())
        }
    }
}

/// Read the bridge's `ErrorResponse.message` from a body, falling back to a
/// generic string when the body is unreadable or not the expected shape.
async fn error_message(resp: http::Response<hyper::body::Incoming>) -> String {
    match read_body(resp).await {
        Ok(body) => serde_json::from_slice::<ErrorResponse>(&body)
            .map(|e| e.message)
            .unwrap_or_else(|_| "unknown error".to_string()),
        Err(_) => "failed to read error response".to_string(),
    }
}

/// The editions that [`SUPERSEDED_HEADER`] names. None if it cannot be read, which is logged.
fn superseded_by(headers: &http::HeaderMap) -> Vec<Edition> {
    let Some(named) = headers.get(SUPERSEDED_HEADER) else {
        return Vec::new();
    };
    let editions = named
        .to_str()
        .ok()
        .and_then(|named| named.split(',').map(str::parse).collect::<Result<_, _>>().ok());
    editions.unwrap_or_else(|| {
        tracing::warn!(header = ?named, "the editions that an answer of the bridge supersedes cannot be read");
        Vec::new()
    })
}

#[cfg(test)]
#[path = "bridge_client_tests.rs"]
mod bridge_client_tests;
