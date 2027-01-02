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

use crate::asked::Starts;
use crate::bridge_client::{BridgeClient, ClientError};
use crate::bridge_state::ServiceState;
use crate::setup::{bridge_install_status_with, BridgeInstallStatus};

/// What to do about a service that is not found running: see [`may`](Self::may).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// For what a person waits for.
    IfStopped,
    /// For the Stop of an Exit, which is to leave no tunnel up and to start nothing.
    UnderWay,
    /// For what must not bring back a bridge that somebody has ended, like the poll for the status.
    Never,
}

/// What [`Endpoint::open`] can do about a service that it does not find running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Deed {
    /// Start it, be it by a connect ([`Starter::Connect`]).
    Start,
    /// Wait for a start that somebody else has asked for.
    AwaitStart,
    /// Connect though its state could not be read. Where a connect starts it, that may bring it back.
    ConnectUnread,
}

impl Start {
    fn may(self, deed: Deed) -> bool {
        match (self, deed) {
            (Self::IfStopped, Deed::Start) => true,
            (Self::IfStopped, Deed::AwaitStart) => true,
            (Self::IfStopped, Deed::ConnectUnread) => true,
            (Self::UnderWay, Deed::Start) => false,
            (Self::UnderWay, Deed::AwaitStart) => true,
            (Self::UnderWay, Deed::ConnectUnread) => true,
            (Self::Never, Deed::Start) => false,
            (Self::Never, Deed::AwaitStart) => false,
            (Self::Never, Deed::ConnectUnread) => false,
        }
    }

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
    /// `ask`: asks for a start now, and returns once the service is RUNNING or somebody else is found to have started it.
    /// Else waits out the start or the stop that is under way, whose end in STOPPED ends the wait too. Only for
    /// [`Starter::ServiceManager`].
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

    /// Connects to the bridge, and starts its service first if it is stopped, `start` says so and `starts` still grants it.
    /// Returns only once that is settled, however long the service takes.
    pub async fn open(&self, start: Start, starts: Starts) -> Result<BridgeClient, OpenError> {
        let mut opening = self.opening(start, starts);
        loop {
            match opening.connect().await {
                Ok(client) => return Ok(client),
                Err(obstacle) => opening.settle(obstacle).await?,
            }
        }
    }

    /// [`open`](Self::open) in its steps, for a caller that holds something for a connect which others are not to wait for
    /// while the service manager is asked.
    pub fn opening(&self, start: Start, starts: Starts) -> Opening {
        Opening {
            starter: (self.service)().starter(),
            endpoint: self.clone(),
            start,
            starts,
            connects: 0,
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
    starts: Starts,
    /// [`Starts::connects`] before the last connect.
    connects: u64,
    /// The process that the last look found RUNNING, if it did.
    last_running: Option<Option<u32>>,
    /// Whether a look found that a connect starts nothing, where that [needs one](Self::claims_connect).
    may_connect: bool,
}

/// Why there is no connection yet.
#[derive(Debug)]
pub enum Obstacle {
    /// The service manager is to be asked before a connect.
    NotAsked,
    Failed(ClientError),
}

/// What a look at the service leads to.
#[derive(Debug)]
enum Step {
    Connect,
    /// See [`Service::run`].
    Run {
        ask: bool,
    },
    Fail(OpenError),
}

impl Opening {
    /// Whether the connect may be made without a look at the service first. If it may because it is to start the service,
    /// this has claimed it.
    fn claims_connect(&self) -> bool {
        match self.starter {
            Starter::ServiceManager => true,
            Starter::Connect => {
                self.may_connect
                    || (self.start.may(Deed::Start) && self.starts.claim_connect())
                    // A look may not find that bridge yet.
                    || (self.start.may(Deed::AwaitStart) && self.starts.is_bridge_to_come())
            }
            Starter::Person => true,
        }
    }

    /// Connects once. The service manager is not asked. Once the bridge has answered a request on the connection, call
    /// [`answered`](Self::answered).
    pub async fn connect(&mut self) -> Result<BridgeClient, Obstacle> {
        if !self.claims_connect() {
            return Err(Obstacle::NotAsked);
        }
        self.connects = self.starts.connects();
        BridgeClient::connect(&self.endpoint.socket_path)
            .await
            .map_err(Obstacle::Failed)
    }

    /// Asks the service manager what the `obstacle` means, and starts the service if that is what it takes. `Ok`: connect
    /// again. Dropped, it asks for no start that it has not [claimed](Starts::claim) by then.
    pub async fn settle(&mut self, obstacle: Obstacle) -> Result<(), OpenError> {
        let obstacle = self.before_a_look(obstacle)?;
        let seen = self.look().await?;
        let found = seen.state;
        let ask = match self.after_a_look(obstacle, seen) {
            Step::Connect => return Ok(()),
            Step::Fail(e) => return Err(e),
            Step::Run { ask } => ask,
        };
        // The one place where a start is asked for.
        let claim = match ask {
            true => Some(self.starts.claim().ok_or(OpenError::Unavailable(found))?),
            false => None,
        };
        let mut service = (self.endpoint.service)();
        let run = move || {
            // It lasts as long as the call, also if nobody waits for the answer any more.
            let _claim = claim;
            service.run(ask)
        };
        match ask_off_thread(run).await.ok_or(SHUTTING_DOWN)? {
            Ok(()) => {
                info!(asked = ask, "waited for the bridge service to run");
                Ok(())
            }
            Err(e) if ask && is_access_denied(&e) => {
                info!("this account may not start the bridge service");
                Err(OpenError::StartRefused)
            }
            Err(e) => {
                warn!(error = &e as &dyn std::error::Error, "the bridge service did not start");
                Err(OpenError::Unavailable(after_a_failed_run(self.look().await?)))
            }
        }
    }

    /// A bridge has answered a request on the connection that [`connect`](Self::connect) opened.
    pub fn answered(&self) {
        self.starts.answered(self.connects);
    }

    /// Fails with what the `obstacle` means if it takes no look at the service to tell. Else hands it back.
    fn before_a_look(&self, obstacle: Obstacle) -> Result<Obstacle, OpenError> {
        match (self.starter, obstacle) {
            // The service manager made the socket with its permissions, which hold whether or not the bridge runs.
            (Starter::Connect, Obstacle::Failed(ClientError::PermissionDenied)) => Err(OpenError::NotAdmitted),
            (Starter::Person, Obstacle::Failed(failure)) => Err(failed_while_running(failure)),
            (_, obstacle) => Ok(obstacle),
        }
    }

    /// What to do about the `obstacle`, by what the service manager says of the service now.
    fn after_a_look(&mut self, obstacle: Obstacle, seen: Seen) -> Step {
        let failure = match obstacle {
            Obstacle::NotAsked => return self.before_the_connect(seen),
            Obstacle::Failed(failure) => failure,
        };
        match self.starter {
            Starter::ServiceManager => self.after_a_connect(failure, seen),
            Starter::Connect if seen.observed == Some(Observed::Running) => Step::Fail(OpenError::Io(failure)),
            Starter::Connect => Step::Fail(OpenError::Unavailable(seen.state)),
            Starter::Person => Step::Fail(failed_while_running(failure)),
        }
    }

    /// Whether to connect where that starts the service, which this request may not do, or not any more.
    fn before_the_connect(&mut self, seen: Seen) -> Step {
        let may_connect = match seen.state {
            ServiceState::Unreadable => self.start.may(Deed::ConnectUnread) && !self.start.may(Deed::Start),
            // Without a service to start, a connect reaches whoever else listens there.
            state => !state.can_start(),
        };
        if !may_connect {
            return Step::Fail(OpenError::Unavailable(seen.state));
        }
        self.may_connect = true;
        Step::Connect
    }

    /// What the `failure` of a connect that starts nothing leads to.
    fn after_a_connect(&mut self, failure: ClientError, seen: Seen) -> Step {
        let last_running = self.last_running.take();
        let (deed, ask) = match seen.observed {
            Some(Observed::Running) if last_running == Some(seen.pid) => {
                return Step::Fail(failed_while_running(failure))
            }
            Some(Observed::Running) => {
                self.last_running = Some(seen.pid);
                return Step::Connect;
            }
            Some(Observed::StartPending) => (Deed::AwaitStart, false),
            // The start is asked for once it has stopped, if the request still stands then.
            Some(Observed::StopPending) if seen.state.can_start() => (Deed::Start, false),
            Some(Observed::Stopped) if seen.state.can_start() => (Deed::Start, true),
            Some(Observed::StopPending) | Some(Observed::Stopped) | None => {
                return Step::Fail(OpenError::Unavailable(seen.state))
            }
        };
        match self.start.may(deed) {
            true => Step::Run { ask },
            false => Step::Fail(OpenError::Unavailable(seen.state)),
        }
    }

    async fn look(&self) -> Result<Seen, OpenError> {
        self.endpoint.look().await.ok_or(SHUTTING_DOWN)
    }
}

/// The runtime is shutting down, so nobody asks any more.
const SHUTTING_DOWN: OpenError = OpenError::Unavailable(ServiceState::Unreadable);

/// What is known of a service that did not come to run while somebody waited for it.
fn after_a_failed_run(seen: Seen) -> ServiceState {
    match seen.observed {
        // It may run at any moment.
        Some(Observed::StartPending) => ServiceState::Unreadable,
        Some(Observed::StopPending) => seen.state,
        Some(Observed::Stopped) => seen.state,
        Some(Observed::Running) => seen.state,
        None => seen.state,
    }
}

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
