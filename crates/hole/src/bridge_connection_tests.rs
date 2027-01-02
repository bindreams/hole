use std::collections::VecDeque;
use std::path::Path;
use std::sync::Mutex;

use hole_bridge::disable_record::DisabledBy;
use hole_bridge::service_scm::call_error::{ScmCall, ScmCallError};
use hole_bridge::socket::LocalListener;

use super::*;
use crate::asked::Asks;
use crate::state::state_tests::{admit, test_socket_path};

// Stubs for the tests of what uses a connection =======================================================================

/// A service in one state, which does not come to run.
struct Stub(Arc<dyn Fn() -> ServiceState + Send + Sync>);

impl Service for Stub {
    fn starter(&self) -> Starter {
        Starter::ServiceManager
    }
    fn observe(&mut self) -> io::Result<Seen> {
        Ok(seen((self.0)()))
    }
    fn run(&mut self, _ask: bool) -> io::Result<()> {
        Err(io::Error::other("this service does not start"))
    }
}

/// A service whose manager answers each look with `state`, and which does not come to run.
pub(crate) fn service_answering(state: impl Fn() -> ServiceState + Send + Sync + 'static) -> ServiceSource {
    let state: Arc<dyn Fn() -> ServiceState + Send + Sync> = Arc::new(state);
    Arc::new(move || Box::new(Stub(Arc::clone(&state))))
}

pub(crate) fn service_stub(status: BridgeInstallStatus) -> ServiceSource {
    service_answering(move || ServiceState::Managed(status))
}

pub(crate) fn stopped_service() -> ServiceSource {
    service_stub(BridgeInstallStatus::Installed)
}

/// The same process runs at each look.
pub(crate) fn running_service() -> ServiceSource {
    service_stub(BridgeInstallStatus::Running)
}

pub(crate) fn at(socket_path: PathBuf, service: ServiceSource) -> Endpoint {
    Endpoint { socket_path, service }
}

// A service that is a table of answers ================================================================================

type Look = Box<dyn FnOnce() -> io::Result<Seen> + Send>;
type Run = Box<dyn FnOnce() -> io::Result<()> + Send>;

/// The answers of a service manager, each for one call and in this order.
enum Answer {
    Look(Look),
    /// The `ask` that the call must have, and what the service does meanwhile.
    Run(bool, Run),
}

/// Clones answer from one table.
#[derive(Clone)]
pub(crate) struct Table {
    starter: Starter,
    answers: Arc<Mutex<VecDeque<Answer>>>,
}

impl Table {
    pub(crate) fn of(starter: Starter) -> Self {
        Self {
            starter,
            answers: Arc::default(),
        }
    }

    fn push(self, answer: Answer) -> Self {
        self.answers.lock().unwrap().push_back(answer);
        self
    }

    pub(crate) fn look(self, seen: Seen) -> Self {
        self.look_after(seen, || ())
    }

    /// A look that returns once this has happened.
    pub(crate) fn look_after(self, seen: Seen, meanwhile: impl FnOnce() + Send + 'static) -> Self {
        self.push(Answer::Look(Box::new(move || {
            meanwhile();
            Ok(seen)
        })))
    }

    pub(crate) fn unreadable(self) -> Self {
        self.push(Answer::Look(Box::new(|| Err(io::Error::other("no service manager")))))
    }

    /// The service is asked to start, and does this until it runs.
    pub(crate) fn start(self, meanwhile: impl FnOnce() -> io::Result<()> + Send + 'static) -> Self {
        self.push(Answer::Run(true, Box::new(meanwhile)))
    }

    /// The start under way is waited for, and this happens meanwhile.
    pub(crate) fn wait(self, meanwhile: impl FnOnce() -> io::Result<()> + Send + 'static) -> Self {
        self.push(Answer::Run(false, Box::new(meanwhile)))
    }

    pub(crate) fn source(&self) -> ServiceSource {
        let table = self.clone();
        Arc::new(move || Box::new(table.clone()))
    }

    #[track_caller]
    pub(crate) fn assert_used(&self) {
        assert_eq!(self.answers.lock().unwrap().len(), 0, "answers that nobody asked for");
    }
}

impl Service for Table {
    fn starter(&self) -> Starter {
        self.starter
    }

    fn observe(&mut self) -> io::Result<Seen> {
        let answer = self.answers.lock().unwrap().pop_front();
        match answer {
            Some(Answer::Look(look)) => look(),
            Some(Answer::Run(ask, _)) => panic!("a look, where the service should be run ({ask})"),
            None => panic!("a look that the test does not state"),
        }
    }

    fn run(&mut self, ask: bool) -> io::Result<()> {
        let answer = self.answers.lock().unwrap().pop_front();
        match answer {
            Some(Answer::Run(stated, meanwhile)) => {
                assert_eq!(ask, stated, "whether a start is asked for");
                meanwhile()
            }
            Some(Answer::Look(_)) => panic!("run ({ask}), where the service should be looked at"),
            None => panic!("run ({ask}), which the test does not state"),
        }
    }
}

/// What a look finds in this `state`, which is no start or stop under way.
pub(crate) fn seen(state: ServiceState) -> Seen {
    use BridgeInstallStatus as S;
    let observed = match state {
        ServiceState::Managed(S::NotInstalled) => None,
        ServiceState::Managed(S::Installed) => Some(Observed::Stopped),
        ServiceState::Managed(S::Disabled(_)) => Some(Observed::Stopped),
        ServiceState::Managed(S::ChangeInProgress) => Some(Observed::Stopped),
        ServiceState::Managed(S::Running) => Some(Observed::Running),
        ServiceState::Unmanaged => None,
        ServiceState::Unreadable => None,
    };
    let pid = (observed == Some(Observed::Running)).then_some(1);
    Seen { state, observed, pid }
}

const STOPPED: ServiceState = ServiceState::Managed(BridgeInstallStatus::Installed);

/// Installed, and in this state of a start or a stop.
pub(crate) fn pending(observed: Observed) -> Seen {
    Seen {
        state: STOPPED,
        observed: Some(observed),
        pid: None,
    }
}

fn running(pid: u32) -> Seen {
    Seen {
        state: ServiceState::Managed(BridgeInstallStatus::Running),
        observed: Some(Observed::Running),
        pid: Some(pid),
    }
}

// Sockets -------------------------------------------------------------------------------------------------------------

/// A socket that nothing is at.
fn free_socket(name: &str) -> PathBuf {
    test_socket_path(&format!("open-{name}"))
}

/// A socket whose bridge refuses this account, until the listener is dropped.
fn refusing_socket(name: &str) -> (PathBuf, LocalListener) {
    let path = free_socket(name);
    let listener = LocalListener::bind(&path).unwrap();
    admit(&path, false);
    (path, listener)
}

/// A bridge that comes up at `path` when this is called, and where it then listens. A connect needs no more of it.
fn comes_up(
    path: &Path,
) -> (
    impl FnOnce() -> io::Result<()> + Send + 'static,
    Arc<Mutex<Option<LocalListener>>>,
) {
    let place = Arc::new(Mutex::new(None));
    let (path, held) = (path.to_owned(), Arc::clone(&place));
    let come_up = move || {
        *held.lock().unwrap() = Some(LocalListener::bind(&path)?);
        Ok(())
    };
    (come_up, place)
}

const EVERY_START: [Start; 3] = [Start::IfStopped, Start::UnderWay, Start::Never];

/// How [`open`] ended.
#[derive(Debug, PartialEq, Eq)]
enum End {
    Open,
    NotAdmitted,
    StartRefused,
    Unavailable(ServiceState),
    Io,
}

/// Opens with every answer of `table`.
async fn opened(socket: &Path, start: Start, table: Table) -> End {
    let end = match at(socket.to_path_buf(), table.source())
        .open(start, Asks::default().starts())
        .await
    {
        Ok(_) => End::Open,
        Err(OpenError::NotAdmitted) => End::NotAdmitted,
        Err(OpenError::StartRefused) => End::StartRefused,
        Err(OpenError::Unavailable(state)) => End::Unavailable(state),
        Err(OpenError::Io(_)) => End::Io,
    };
    table.assert_used();
    end
}

fn managed() -> Table {
    Table::of(Starter::ServiceManager)
}

fn access_denied(call: ScmCall) -> io::Result<()> {
    Err(ScmCallError { call, code: 5 }.into_io())
}

// open ================================================================================================================

#[skuld::test]
async fn a_bridge_that_answers_is_not_looked_up() {
    for starter in [Starter::ServiceManager, Starter::Person] {
        for start in EVERY_START {
            let path = free_socket("there");
            let _bridge = LocalListener::bind(&path).unwrap();
            assert_eq!(opened(&path, start, Table::of(starter)).await, End::Open, "{starter:?}");
        }
    }
}

/// Its socket's file may still be there, and refuse this account.
#[skuld::test]
async fn a_stopped_service_is_started_by_a_connect() {
    let path = free_socket("stopped");
    let (come_up, _bridge) = comes_up(&path);
    let table = managed().look(seen(STOPPED)).start(come_up);
    assert_eq!(opened(&path, Start::IfStopped, table).await, End::Open);

    let (path, _bridge) = refusing_socket("stopped-refuses");
    let socket = path.clone();
    let table = managed().look(seen(STOPPED)).start(move || {
        admit(&socket, true);
        Ok(())
    });
    assert_eq!(opened(&path, Start::IfStopped, table).await, End::Open);
}

#[skuld::test]
async fn a_service_that_stops_is_started_after_that() {
    let path = free_socket("stopping");
    let (come_up, _bridge) = comes_up(&path);
    let table = managed()
        .look(pending(Observed::StopPending))
        .wait(|| Ok(()))
        .look(seen(STOPPED))
        .start(come_up);
    assert_eq!(opened(&path, Start::IfStopped, table).await, End::Open);
}

#[skuld::test]
async fn a_start_under_way_is_waited_for_and_not_asked_for() {
    let path = free_socket("starting");
    let (come_up, _bridge) = comes_up(&path);
    let table = managed().look(pending(Observed::StartPending)).wait(come_up);
    assert_eq!(opened(&path, Start::IfStopped, table).await, End::Open);
}

/// The start that was waited for may have failed.
#[skuld::test]
async fn a_start_under_way_that_fails_is_followed_by_one_of_our_own() {
    let path = free_socket("starting-fails");
    let (come_up, _bridge) = comes_up(&path);
    let table = managed()
        .look(pending(Observed::StartPending))
        .wait(|| Ok(()))
        .look(seen(STOPPED))
        .start(come_up);
    assert_eq!(opened(&path, Start::IfStopped, table).await, End::Open);
}

#[skuld::test]
async fn a_poll_starts_nothing() {
    let (refusing, _bridge) = refusing_socket("poll");
    for path in [refusing, free_socket("poll")] {
        for stopped in [
            seen(STOPPED),
            pending(Observed::StopPending),
            pending(Observed::StartPending),
        ] {
            let end = opened(&path, Start::Never, managed().look(stopped)).await;
            assert_eq!(end, End::Unavailable(STOPPED), "{stopped:?}");
        }
    }
}

#[skuld::test]
async fn a_service_that_cannot_start_is_not_asked_to() {
    use BridgeInstallStatus::*;
    let (path, _bridge) = refusing_socket("cannot");
    for status in [
        NotInstalled,
        Disabled(DisabledBy::InterruptedChange),
        Disabled(DisabledBy::Elsewhere),
        ChangeInProgress,
    ] {
        let state = ServiceState::Managed(status);
        for start in EVERY_START {
            let end = opened(&path, start, managed().look(seen(state))).await;
            assert_eq!(end, End::Unavailable(state), "{start:?}");
        }
    }
    for start in EVERY_START {
        let end = opened(&path, start, managed().unreadable()).await;
        assert_eq!(end, End::Unavailable(ServiceState::Unreadable));
    }
}

#[skuld::test]
async fn a_refusal_while_running_by_the_same_process_is_not_admitted() {
    let (path, _bridge) = refusing_socket("refused");
    for start in EVERY_START {
        let table = managed().look(running(1)).look(running(1));
        assert_eq!(opened(&path, start, table).await, End::NotAdmitted);
    }
}

#[skuld::test]
async fn a_refusal_followed_by_another_process_goes_round() {
    let (path, _bridge) = refusing_socket("another");
    for start in EVERY_START {
        let table = managed().look(running(1)).look(running(2)).look(running(2));
        assert_eq!(opened(&path, start, table).await, End::NotAdmitted);

        let table = managed()
            .look(running(1))
            .look(seen(ServiceState::Managed(BridgeInstallStatus::NotInstalled)));
        let gone = End::Unavailable(ServiceState::Managed(BridgeInstallStatus::NotInstalled));
        assert_eq!(opened(&path, start, table).await, gone);
    }
}

/// The looks before a start say nothing of the process after it, whatever its id.
#[skuld::test]
async fn a_start_between_two_looks_makes_another_process() {
    let (path, _bridge) = refusing_socket("between");
    let table = managed()
        .look(running(1))
        .look(seen(STOPPED))
        .start(|| Ok(()))
        .look(running(1))
        .look(running(1));
    assert_eq!(opened(&path, Start::IfStopped, table).await, End::NotAdmitted);
}

#[skuld::test]
async fn a_running_bridge_that_does_not_listen_is_a_failed_connection() {
    for start in EVERY_START {
        let table = managed().look(running(1)).look(running(1));
        assert_eq!(opened(&free_socket("deaf"), start, table).await, End::Io);
    }
}

#[skuld::test]
async fn a_start_that_this_account_may_not_ask_for_is_refused() {
    let (path, _bridge) = refusing_socket("may-not");
    for call in [ScmCall::OpenService, ScmCall::StartService] {
        let table = managed().look(seen(STOPPED)).start(move || access_denied(call));
        assert_eq!(opened(&path, Start::IfStopped, table).await, End::StartRefused);
    }
}

#[skuld::test]
async fn a_start_that_fails_leaves_the_service_unavailable() {
    let table = managed()
        .look(seen(STOPPED))
        .start(|| Err(io::Error::other("it stopped again")))
        .look(seen(STOPPED));
    let end = opened(&free_socket("fails"), Start::IfStopped, table).await;
    assert_eq!(end, End::Unavailable(STOPPED));
}

/// A connect would bring back a bridge that has ended.
#[skuld::test]
async fn a_poll_does_not_connect_where_that_starts_a_bridge() {
    let by_connect = || Table::of(Starter::Connect);
    let path = free_socket("launchd");
    let _service_manager = LocalListener::bind(&path).unwrap();

    let end = opened(&path, Start::Never, by_connect().look(seen(STOPPED))).await;
    assert_eq!(end, End::Unavailable(STOPPED));
    let end = opened(&path, Start::Never, by_connect().unreadable()).await;
    assert_eq!(end, End::Unavailable(ServiceState::Unreadable));

    assert_eq!(
        opened(&path, Start::Never, by_connect().look(running(1))).await,
        End::Open
    );
    assert_eq!(opened(&path, Start::IfStopped, by_connect()).await, End::Open);
    // No service has the socket, so somebody runs a bridge by hand.
    let none = seen(ServiceState::Managed(BridgeInstallStatus::NotInstalled));
    assert_eq!(opened(&path, Start::Never, by_connect().look(none)).await, End::Open);
}

/// The service manager made the socket with its permissions, so they hold whether or not the bridge runs.
#[skuld::test]
async fn a_failed_connect_where_that_starts_a_bridge_is_named_by_the_service() {
    let by_connect = || Table::of(Starter::Connect);
    let (refusing, _bridge) = refusing_socket("launchd-refuses");
    assert_eq!(
        opened(&refusing, Start::IfStopped, by_connect()).await,
        End::NotAdmitted
    );

    let free = free_socket("launchd-free");
    let gone = ServiceState::Managed(BridgeInstallStatus::Disabled(DisabledBy::InterruptedChange));
    let end = opened(&free, Start::IfStopped, by_connect().look(seen(gone))).await;
    assert_eq!(end, End::Unavailable(gone));
    let end = opened(&free, Start::IfStopped, by_connect().look(running(1))).await;
    assert_eq!(end, End::Io);
}

#[skuld::test]
async fn a_bridge_run_by_hand_is_neither_looked_up_nor_started() {
    let (refusing, _bridge) = refusing_socket("external");
    for start in EVERY_START {
        let table = || Table::of(Starter::Person);
        assert_eq!(opened(&refusing, start, table()).await, End::NotAdmitted);
        assert_eq!(opened(&free_socket("external-gone"), start, table()).await, End::Io);
    }
}

// What each answer means ==============================================================================================

/// What the service manager says of the service at every look.
#[derive(Debug, Clone, Copy)]
enum Says {
    NotInstalled,
    Stopped,
    Starting,
    Stopping,
    Running,
    NeedsRepair,
    Disabled,
    /// Disabled while it still ends.
    DisabledStopping,
    BeingChanged,
    Unreadable,
}

impl Says {
    fn seen(self) -> Seen {
        use BridgeInstallStatus as S;
        let managed = |status| seen(ServiceState::Managed(status));
        match self {
            Self::NotInstalled => managed(S::NotInstalled),
            Self::Stopped => managed(S::Installed),
            Self::Starting => pending(Observed::StartPending),
            Self::Stopping => pending(Observed::StopPending),
            Self::Running => managed(S::Running),
            Self::NeedsRepair => managed(S::Disabled(DisabledBy::InterruptedChange)),
            Self::Disabled => managed(S::Disabled(DisabledBy::Elsewhere)),
            Self::DisabledStopping => Seen {
                observed: Some(Observed::StopPending),
                ..managed(S::Disabled(DisabledBy::Elsewhere))
            },
            Self::BeingChanged => managed(S::ChangeInProgress),
            Self::Unreadable => seen(ServiceState::Unreadable),
        }
    }
}

/// What every connect says.
#[derive(Debug, Clone, Copy)]
enum Connect {
    Opens,
    Refuses,
    Fails,
}

/// What an opening comes to without anything changing meanwhile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Comes {
    /// To a connection.
    Open,
    /// To a request for a start.
    Asks,
    /// To a wait that asks for nothing.
    Waits,
    NotAdmitted,
    Io,
    /// To the end that names the state of the service.
    Unavailable,
}

/// No service manager is asked: what it `says` is handed over.
fn comes(starter: Starter, start: Start, says: Says, connect: Connect) -> Comes {
    let mut opening = at(PathBuf::new(), Table::of(starter).source()).opening(start, Asks::default().starts());
    loop {
        let obstacle = match connect {
            _ if !opening.claims_connect() => Obstacle::NotAsked,
            Connect::Opens => return Comes::Open,
            Connect::Refuses => Obstacle::Failed(ClientError::PermissionDenied),
            Connect::Fails => Obstacle::Failed(crate::state::state_tests::transport_err()),
        };
        let step = match opening.before_a_look(obstacle) {
            Ok(obstacle) => opening.after_a_look(obstacle, says.seen()),
            Err(e) => Step::Fail(e),
        };
        return match step {
            Step::Connect => continue,
            Step::Run { ask: true } => Comes::Asks,
            Step::Run { ask: false } => Comes::Waits,
            Step::Fail(OpenError::NotAdmitted) => Comes::NotAdmitted,
            Step::Fail(OpenError::Io(_)) => Comes::Io,
            Step::Fail(OpenError::Unavailable(state)) => {
                assert_eq!(state, says.seen().state, "{starter:?} {start:?} {connect:?}");
                Comes::Unavailable
            }
            Step::Fail(OpenError::StartRefused) => panic!("nobody was asked for a start"),
        };
    }
}

/// On Windows a connect starts nothing, and on macOS it does.
#[skuld::test]
fn what_opening_comes_to_by_the_start_the_service_and_the_connect() {
    use Comes::{Asks, Io, NotAdmitted, Open, Unavailable as Un, Waits};
    use Says::*;
    use Starter::{Connect as MacOs, ServiceManager as Windows};
    // Per row: for IfStopped, UnderWay and Never each, what comes of a connect that opens, is refused, and fails.
    #[rustfmt::skip]
    let table = [
        (Windows, NotInstalled,     [[Open, Un, Un],             [Open, Un, Un],             [Open, Un, Un]]),
        (Windows, Stopped,          [[Open, Asks, Asks],         [Open, Un, Un],             [Open, Un, Un]]),
        (Windows, Starting,         [[Open, Waits, Waits],       [Open, Waits, Waits],       [Open, Un, Un]]),
        // The start is asked for once it has stopped.
        (Windows, Stopping,         [[Open, Waits, Waits],       [Open, Un, Un],             [Open, Un, Un]]),
        (Windows, Running,          [[Open, NotAdmitted, Io],    [Open, NotAdmitted, Io],    [Open, NotAdmitted, Io]]),
        (Windows, NeedsRepair,      [[Open, Un, Un],             [Open, Un, Un],             [Open, Un, Un]]),
        (Windows, Disabled,         [[Open, Un, Un],             [Open, Un, Un],             [Open, Un, Un]]),
        (Windows, DisabledStopping, [[Open, Un, Un],             [Open, Un, Un],             [Open, Un, Un]]),
        (Windows, BeingChanged,     [[Open, Un, Un],             [Open, Un, Un],             [Open, Un, Un]]),
        (Windows, Unreadable,       [[Open, Un, Un],             [Open, Un, Un],             [Open, Un, Un]]),
        // launchd tells of no start and no stop under way.
        (MacOs,   NotInstalled,     [[Open, NotAdmitted, Un],    [Open, NotAdmitted, Un],    [Open, NotAdmitted, Un]]),
        (MacOs,   Stopped,          [[Open, NotAdmitted, Un],    [Un, Un, Un],               [Un, Un, Un]]),
        (MacOs,   Running,          [[Open, NotAdmitted, Io],    [Open, NotAdmitted, Io],    [Open, NotAdmitted, Io]]),
        (MacOs,   NeedsRepair,      [[Open, NotAdmitted, Un],    [Open, NotAdmitted, Un],    [Open, NotAdmitted, Un]]),
        (MacOs,   Disabled,         [[Open, NotAdmitted, Un],    [Open, NotAdmitted, Un],    [Open, NotAdmitted, Un]]),
        (MacOs,   BeingChanged,     [[Open, NotAdmitted, Un],    [Open, NotAdmitted, Un],    [Open, NotAdmitted, Un]]),
        (MacOs,   Unreadable,       [[Open, NotAdmitted, Un],    [Open, NotAdmitted, Un],    [Un, Un, Un]]),
    ];
    let mut wrong = Vec::new();
    for (starter, says, by_start) in table {
        for (start, expected) in EVERY_START.into_iter().zip(by_start) {
            let got = [Connect::Opens, Connect::Refuses, Connect::Fails].map(|it| comes(starter, start, says, it));
            if got != expected {
                wrong.push(format!("{starter:?} {says:?} {start:?}: {got:?}, not {expected:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A start that was waited for and failed says nothing of whether the bridge runs by now. So the service manager is asked.
#[skuld::test]
async fn after_a_failed_start_the_state_of_the_service_is_what_it_is_then() {
    let fails = || Err(io::Error::other("the wait broke off"));
    let gone = ServiceState::Managed(BridgeInstallStatus::Disabled(DisabledBy::Elsewhere));
    let rows = [
        (seen(STOPPED), STOPPED),
        (seen(gone), gone),
        (running(1), running(1).state),
        // It may be up at any moment.
        (pending(Observed::StartPending), ServiceState::Unreadable),
        (seen(ServiceState::Unreadable), ServiceState::Unreadable),
    ];
    for (then, expected) in rows {
        let before = pending(Observed::StartPending);
        for table in [
            managed().look(before).wait(fails).look(then),
            managed().look(seen(STOPPED)).start(fails).look(then),
        ] {
            let end = opened(&free_socket("broke-off"), Start::IfStopped, table).await;
            assert_eq!(end, End::Unavailable(expected), "{then:?}");
        }
    }
}

/// Nobody was asked for a start, so none was refused.
#[skuld::test]
async fn a_wait_that_is_denied_is_no_refused_start() {
    let table = managed()
        .look(pending(Observed::StartPending))
        .wait(|| access_denied(ScmCall::OpenService))
        .look(pending(Observed::StartPending));
    let end = opened(&free_socket("wait-denied"), Start::IfStopped, table).await;
    assert_eq!(end, End::Unavailable(ServiceState::Unreadable));
}
