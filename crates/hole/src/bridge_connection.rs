//! The one way from this program to the bridge: [`Endpoint::open`] connects, and starts the service first if that is
//! what stands in the way.
//!
//! A connection that fails says nothing by itself. The socket's file outlives the service, and a stopped bridge's may
//! refuse an account that a running one admits. So the service manager is asked what the failure means.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use hole_bridge::platform::os;
use hole_bridge::service_scm::call_error::is_access_denied;
use hole_bridge::service_scm::{Observed, OnStopped};
use hole_common::protocol::BridgeRequest;
use tracing::{info, warn};

use crate::bridge_client::{BridgeClient, ClientError};
use crate::bridge_state::ServiceState;
use crate::setup::{bridge_install_status_with, BridgeInstallStatus};

/// Whether to start a service that does not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    IfStopped,
    Never,
}

impl Start {
    /// For a request of the app. A person waits for the answer to those that start the service. The app sends the others by
    /// itself.
    pub fn for_request(request: &BridgeRequest) -> Self {
        match request {
            BridgeRequest::Start { .. } => Self::IfStopped,
            BridgeRequest::Stop { .. } => Self::IfStopped,
            BridgeRequest::Unblock { .. } => Self::IfStopped,
            BridgeRequest::LockdownOn { .. } => Self::IfStopped,
            BridgeRequest::LockdownOff => Self::IfStopped,
            BridgeRequest::ChangeSettings(_) => Self::IfStopped,
            BridgeRequest::ApplyUpdate { .. } => Self::IfStopped,
            BridgeRequest::TestServer { .. } => Self::IfStopped,
            BridgeRequest::Status => Self::Never,
            BridgeRequest::Metrics => Self::Never,
            BridgeRequest::Diagnostics => Self::Never,
            BridgeRequest::GetSettings => Self::Never,
            BridgeRequest::RefreshAccess => Self::Never,
        }
    }
}

/// Why there is no connection.
#[derive(Debug)]
pub enum OpenError {
    /// The running bridge refused this account.
    NotAdmitted,
    /// The service is stopped, and this account may not start it.
    StartRefused,
    /// The service does not run, and was not started.
    Unavailable(ServiceState),
    /// The bridge runs, as far as anybody can tell, and the connection failed.
    Io(ClientError),
}

impl From<OpenError> for ClientError {
    fn from(error: OpenError) -> Self {
        match error {
            OpenError::NotAdmitted => Self::PermissionDenied,
            OpenError::StartRefused => Self::StartRefused,
            OpenError::Unavailable(state) => Self::Unavailable(state),
            OpenError::Io(error) => error,
        }
    }
}

/// Who starts the bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Starter {
    /// The service manager, when asked to.
    ServiceManager,
    /// The service manager, which holds the socket, on each connect to it while no bridge runs.
    Connect,
    /// Whoever set `HOLE_BRIDGE_SOCKET`. No service manager knows of it.
    Person,
}

/// One look at the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    pub state: ServiceState,
    /// What its process does. `None` if there is no service.
    pub observed: Option<Observed>,
    /// Its process while it is RUNNING.
    pub pid: Option<u32>,
}

/// The service as its manager knows it. Each call may block, and keeps nothing open once it returns.
pub trait Service: Send {
    fn starter(&self) -> Starter;
    fn observe(&mut self) -> io::Result<Seen>;
    /// Returns once the service is RUNNING. `ask`: whether to ask for the start, or only to wait for one under way, whose
    /// end in STOPPED ends the wait too. Only for [`Starter::ServiceManager`].
    fn run(&mut self, ask: bool) -> io::Result<()>;
}

/// Makes the [`Service`] for one use.
pub type ServiceSource = Arc<dyn Fn() -> Box<dyn Service> + Send + Sync>;

/// Where the bridge listens, and its service.
#[derive(Clone)]
pub struct Endpoint {
    pub socket_path: PathBuf,
    pub service: ServiceSource,
}

impl Endpoint {
    /// The service that Hole installs.
    pub fn installed() -> Self {
        Self {
            socket_path: hole_common::protocol::default_bridge_socket_path(),
            service: Arc::new(|| Box::new(InstalledService)),
        }
    }

    /// A bridge that somebody runs by hand.
    pub fn external(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            service: Arc::new(|| Box::new(ExternalBridge)),
        }
    }

    /// Connects to the bridge, and starts its service first if it is stopped and `start` says so. Returns only once that is
    /// settled, however long the service takes.
    pub async fn open(&self, start: Start) -> Result<BridgeClient, OpenError> {
        let mut opening = self.opening(start);
        loop {
            match opening.connect().await {
                Ok(client) => return Ok(client),
                Err(obstacle) => opening.settle(obstacle).await?,
            }
        }
    }

    /// [`open`](Self::open) in its steps, for a caller that holds something for a connect which others are not to wait for
    /// while the service manager is asked.
    pub fn opening(&self, start: Start) -> Opening {
        Opening {
            starter: (self.service)().starter(),
            endpoint: self.clone(),
            start,
            last_running: None,
            may_connect: false,
        }
    }

    async fn look(&self) -> Option<Seen> {
        let mut service = (self.service)();
        let seen = ask_off_thread(move || service.observe()).await?;
        Some(seen.unwrap_or_else(|e| Seen {
            state: ServiceState::of(Err(e)),
            observed: None,
            pid: None,
        }))
    }

    /// Asks the service manager for the state of the service. `None` as [`ask_off_thread`] answers it.
    pub async fn service_state(&self) -> Option<ServiceState> {
        self.look().await.map(|seen| seen.state)
    }
}

/// An [`Endpoint::open`] under way: [`connect`](Self::connect), then [`settle`](Self::settle) what stood in the way and
/// connect again, until either gives the end.
///
/// A refusal counts once it fell between two looks that found the same process RUNNING. A bridge settles the access list of
/// its socket before it reports RUNNING, so it is this one that does not admit the account.
pub struct Opening {
    endpoint: Endpoint,
    starter: Starter,
    start: Start,
    /// The process that the last look found RUNNING, if it did.
    last_running: Option<Option<u32>>,
    /// Whether a look found that a connect starts nothing, where that [needs one](Self::looks_first).
    may_connect: bool,
}

/// Why there is no connection yet.
#[derive(Debug)]
pub enum Obstacle {
    /// The service manager is to be asked before a connect.
    NotAsked,
    Failed(ClientError),
}

impl Opening {
    /// Whether the service manager is asked before the connect, which would start the service.
    fn looks_first(&self) -> bool {
        match (self.starter, self.start) {
            (Starter::ServiceManager, _) => false,
            (Starter::Connect, Start::IfStopped) => false,
            (Starter::Connect, Start::Never) => !self.may_connect,
            (Starter::Person, _) => false,
        }
    }

    /// Connects once. The service manager is not asked.
    pub async fn connect(&self) -> Result<BridgeClient, Obstacle> {
        if self.looks_first() {
            return Err(Obstacle::NotAsked);
        }
        BridgeClient::connect(&self.endpoint.socket_path)
            .await
            .map_err(Obstacle::Failed)
    }

    /// Asks the service manager what the `obstacle` means, and starts the service if that is what it takes. `Ok`: connect
    /// again.
    pub async fn settle(&mut self, obstacle: Obstacle) -> Result<(), OpenError> {
        let failure = match obstacle {
            Obstacle::NotAsked => return self.look_first().await,
            Obstacle::Failed(failure) => failure,
        };
        match self.starter {
            Starter::ServiceManager => self.settle_managed(failure).await,
            Starter::Connect => Err(self.failed_to_start_by_connect(failure).await),
            Starter::Person => Err(failed_while_running(failure)),
        }
    }

    async fn settle_managed(&mut self, failure: ClientError) -> Result<(), OpenError> {
        let seen = self.look().await?;
        let ask = match seen.observed {
            Some(Observed::Running) if self.last_running == Some(seen.pid) => {
                return Err(failed_while_running(failure))
            }
            Some(Observed::Running) => {
                self.last_running = Some(seen.pid);
                return Ok(());
            }
            Some(Observed::StartPending) => false,
            Some(Observed::Stopped) => true,
            Some(Observed::StopPending) => true,
            None => return Err(OpenError::Unavailable(seen.state)),
        };
        self.last_running = None;
        let may_run = !ask || seen.state.can_start();
        if self.start == Start::Never || !may_run {
            return Err(OpenError::Unavailable(seen.state));
        }
        // The one place where a start is asked for.
        let mut service = (self.endpoint.service)();
        match ask_off_thread(move || service.run(ask)).await.ok_or(SHUTTING_DOWN)? {
            Ok(()) => {
                info!(asked = ask, "waited for the bridge service to run");
                Ok(())
            }
            Err(e) if is_access_denied(&e) => {
                info!("this account may not start the bridge service");
                Err(OpenError::StartRefused)
            }
            Err(e) => {
                warn!(error = &e as &dyn std::error::Error, "the bridge service did not start");
                Err(OpenError::Unavailable(seen.state))
            }
        }
    }

    async fn look_first(&mut self) -> Result<(), OpenError> {
        let seen = self.look().await?;
        // Without a service to start, a connect reaches whoever else listens there.
        if seen.state.can_start() || seen.state == ServiceState::Unreadable {
            return Err(OpenError::Unavailable(seen.state));
        }
        self.may_connect = true;
        Ok(())
    }

    /// What the `failure` of a connect means that would have started the service.
    async fn failed_to_start_by_connect(&self, failure: ClientError) -> OpenError {
        if let ClientError::PermissionDenied = failure {
            return OpenError::NotAdmitted;
        }
        match self.look().await {
            Err(e) => e,
            Ok(seen) if seen.observed == Some(Observed::Running) => OpenError::Io(failure),
            Ok(seen) => OpenError::Unavailable(seen.state),
        }
    }

    async fn look(&self) -> Result<Seen, OpenError> {
        self.endpoint.look().await.ok_or(SHUTTING_DOWN)
    }
}

/// The runtime is shutting down, so nobody asks any more.
const SHUTTING_DOWN: OpenError = OpenError::Unavailable(ServiceState::Unreadable);

/// What the `failure` to connect to a bridge that runs means.
fn failed_while_running(failure: ClientError) -> OpenError {
    match failure {
        ClientError::PermissionDenied => OpenError::NotAdmitted,
        failure => OpenError::Io(failure),
    }
}

/// Asks `source` on a blocking thread: it may spawn processes and wait on them. `None` if the runtime is shutting down:
/// nobody is left to show the answer to.
pub(crate) async fn ask_off_thread<T: Send + 'static>(source: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    match tokio::task::spawn_blocking(source).await {
        Ok(answer) => Some(answer),
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        Err(e) => {
            tracing::debug!(
                error = &e as &dyn std::error::Error,
                "what is known of the bridge without it was not asked for"
            );
            None
        }
    }
}

/// The service that Hole installs.
struct InstalledService;

impl Service for InstalledService {
    fn starter(&self) -> Starter {
        match os::A_CONNECT_STARTS_THE_SERVICE {
            true => Starter::Connect,
            false => Starter::ServiceManager,
        }
    }

    fn observe(&mut self) -> io::Result<Seen> {
        let activity = os::service_activity()?;
        let observed = activity.map(|(observed, _)| observed);
        let status = bridge_install_status_with(
            || Ok(activity.is_some()),
            || Ok(observed == Some(Observed::Running)),
            os::disabled_state,
        )?;
        debug_assert_eq!(
            status == BridgeInstallStatus::Running,
            observed == Some(Observed::Running)
        );
        Ok(Seen {
            state: ServiceState::Managed(status),
            observed,
            pid: activity.and_then(|(_, pid)| pid),
        })
    }

    fn run(&mut self, ask: bool) -> io::Result<()> {
        os::await_running(match ask {
            true => OnStopped::Start,
            false => OnStopped::Return,
        })
    }
}

/// A bridge that somebody runs by hand.
struct ExternalBridge;

impl Service for ExternalBridge {
    fn starter(&self) -> Starter {
        Starter::Person
    }

    fn observe(&mut self) -> io::Result<Seen> {
        Ok(Seen {
            state: ServiceState::Unmanaged,
            observed: None,
            pid: None,
        })
    }

    fn run(&mut self, _ask: bool) -> io::Result<()> {
        unreachable!("no service manager starts it")
    }
}

#[cfg(test)]
#[path = "bridge_connection_tests.rs"]
pub(crate) mod bridge_connection_tests;
