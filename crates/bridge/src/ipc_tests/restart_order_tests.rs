//! What happens between any two steps of a restart. The test makes the driver's looks and steps itself, so each event has
//! its exact place among them. The clock is paused: it moves only while the bridge waits for it.

use std::sync::Mutex as StdMutex;
use std::time::Duration;

use tokio::time::Instant;
use tun_engine::routing::CoverPresence;

use super::boot_connect_tests::one_thread;
use super::settings_connect_tests::one_server;
use super::*;
use crate::network_reader::Network;
use crate::proxy_manager::proxy_manager_tests::{
    MockProxy as ManagerProxy, MockProxyState, MockRouting as ManagerRouting, MockRoutingState,
};
use crate::reconciler::driver::Driver;
use crate::test_support::upstream::over_ipv4;

type Manager = Arc<Mutex<ProxyManager<ManagerProxy, ManagerRouting>>>;

/// Longer than any wait of the bridge.
const AN_HOUR: Duration = Duration::from_secs(3600);

/// The port of the server that [`Event::Settings`] selects. [`one_server`] has another one.
const OTHER_PORT: u16 = 8399;

type StartHook = Arc<StdMutex<Option<Box<dyn Fn() + Send>>>>;

/// A bridge that the person has connected over network 7, and that has looked at it. Nothing runs the driver but the test.
struct Bridge {
    dir: tempfile::TempDir,
    router: axum::Router,
    client: TestClient,
    manager: Manager,
    proxy: Arc<MockProxyState>,
    routing: Arc<MockRoutingState>,
    connection: Connection,
    driver: Driver<ManagerProxy, ManagerRouting, crate::dns::system::SystemDns>,
    /// Runs at each start that gets as far as the proxy.
    on_start: StartHook,
}

/// Whether Lockdown is on, and since when.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lockdown {
    Off,
    BeforeTheConnect,
    /// Nothing is blocked yet.
    TickedWhileConnected,
}

impl Bridge {
    async fn connected(lockdown: Lockdown) -> Self {
        tokio::time::pause();
        let dir = tempfile::tempdir().unwrap();
        save_settings(dir.path(), one_server());
        let other = ServerEntry {
            id: "other".into(),
            server_port: OTHER_PORT,
            ..sample_config().server
        };
        save_settings(dir.path(), [SettingsChange::AddServers(vec![other])]);

        let on_start = StartHook::default();
        let hook = Arc::clone(&on_start);
        let proxy = ManagerProxy::new().with_start_hook(move || {
            if let Some(hook) = &*hook.lock().unwrap() {
                hook();
            }
        });
        let routing = ManagerRouting::new(dir.path().to_owned());
        let (proxy_state, routing_state) = (proxy.state_handle(), routing.state());
        let manager = ProxyManager::new(proxy, routing, MockTun::new(), OwnGroup::unneeded());
        let (connection, network) = (manager.connection_handle(), manager.network_reader_handle());
        tokio::spawn(async move { network.keep_a_paused_clock().await });
        let manager = Arc::new(Mutex::new(manager));
        let log_dir = dir.path().join("log");
        let state = IpcState::new(Arc::clone(&manager), OWN_VERSION, log_dir, PathBuf::new(), lifecycle());
        let driver = Driver::new(&manager, &state.lifecycle).await;
        let router = build_router(Arc::new(state), "test");

        let mut bridge = Self {
            client: TestClient::without_socket(router.clone()).await,
            dir,
            router,
            manager,
            proxy: proxy_state,
            routing: routing_state,
            connection,
            driver,
            on_start,
        };
        if lockdown == Lockdown::BeforeTheConnect {
            bridge.set_lockdown(true).await;
        }
        let connect = post_start_from(&mut bridge.client, &SessionSource::Settings, "A");
        assert_eq!(consume(connect.await).await, 200);
        if lockdown == Lockdown::TickedWhileConnected {
            bridge.set_lockdown(true).await;
        }
        bridge.look_and_act().await;
        bridge
    }

    async fn set_lockdown(&mut self, on: bool) {
        assert_eq!(consume(post_lockdown(&mut self.client, on).await).await, 200);
    }

    /// The driver's next look, and how long the driver waited for a reason to make it.
    async fn look(&mut self) -> (Network, Duration) {
        let began = Instant::now();
        let live = self.driver.due().await;
        (live, began.elapsed())
    }

    /// Looks, and does what follows.
    async fn look_and_act(&mut self) {
        let (live, _) = self.look().await;
        self.driver.act(live).await;
    }

    /// Returns once the work that is queued for the proxy is done.
    async fn proxy_is_free(&self) {
        drop(self.manager.lock().await);
    }

    fn set_network(&self, network: Option<Upstream>) {
        *self.routing.upstream.lock().unwrap() = network;
    }

    fn state(&self) -> ConnectionState {
        self.connection.report().state
    }

    fn block(&self) -> CoverPresence {
        *self.routing.cover_presence.lock().unwrap()
    }

    fn stops(&self) -> u32 {
        self.proxy.stop_calls.load(Ordering::SeqCst)
    }

    async fn told(&mut self) -> (ConnectionState, String) {
        let state = get_status(&mut self.client).await.state;
        (state, get_diagnostics(&mut self.client).await.bridge)
    }

    async fn disconnect(self) {
        self.manager.lock().await.disconnect_and_open(|_| {}).await.unwrap();
    }
}

/// What can happen while a restart is under way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    /// Another server is selected.
    Settings,
    Unblock,
    LockdownOff,
    LockdownOn,
    LockdownOffAndOn,
    /// No block can be put up, until two rounds of the driver later.
    FailedBlock,
    /// The default routes cannot be read, until two rounds of the driver later.
    UnreadableNetwork,
}

impl Event {
    const ALL: [Self; 7] = [
        Self::Settings,
        Self::Unblock,
        Self::LockdownOff,
        Self::LockdownOn,
        Self::LockdownOffAndOn,
        Self::FailedBlock,
        Self::UnreadableNetwork,
    ];

    /// Those that ask for the connection to be tried now.
    const REQUESTS: [Self; 3] = [Self::Settings, Self::Unblock, Self::LockdownOff];

    fn is_a_request(self) -> bool {
        match self {
            Event::Settings | Event::Unblock | Event::LockdownOff | Event::LockdownOffAndOn => true,
            Event::LockdownOn | Event::FailedBlock | Event::UnreadableNetwork => false,
        }
    }

    fn lifts_the_block(self) -> bool {
        match self {
            Event::Unblock | Event::LockdownOff | Event::LockdownOffAndOn => true,
            Event::Settings | Event::LockdownOn | Event::FailedBlock | Event::UnreadableNetwork => false,
        }
    }

    fn lasts(self) -> bool {
        match self {
            Event::FailedBlock | Event::UnreadableNetwork => true,
            Event::Settings | Event::Unblock | Event::LockdownOff | Event::LockdownOn | Event::LockdownOffAndOn => {
                false
            }
        }
    }

    /// Returns once it is answered.
    async fn send(self, client: &mut TestClient, routing: &MockRoutingState) {
        let select = SettingsChange::SelectServer { id: "other".into() };
        let answer = match self {
            Event::Settings => post_settings(client, &select).await,
            Event::Unblock => post_unblock(client).await,
            Event::LockdownOff => post_lockdown(client, false).await,
            Event::LockdownOn => post_lockdown(client, true).await,
            Event::LockdownOffAndOn => {
                assert_eq!(consume(post_lockdown(client, false).await).await, 200);
                post_lockdown(client, true).await
            }
            Event::FailedBlock => return routing.fail_lockdown.store(true, Ordering::SeqCst),
            Event::UnreadableNetwork => return *routing.upstream.lock().unwrap() = None,
        };
        assert_eq!(consume(answer).await, 200, "{self:?}");
    }
}

// One event ===========================================================================================================

/// The driver has made its first try of a restart, and has not seen yet what that left.
#[skuld::test]
fn a_request_to_try_that_comes_before_the_driver_looks_again_is_not_lost() {
    for request in Event::REQUESTS {
        one_thread().block_on(async {
            let mut bridge = Bridge::connected(Lockdown::TickedWhileConnected).await;
            bridge.routing.fail_lockdown.store(true, Ordering::SeqCst);
            bridge.set_network(Some(over_ipv4(8)));
            bridge.look_and_act().await;
            assert_eq!((bridge.block(), bridge.stops()), (CoverPresence::Absent, 0), "setup");

            request.send(&mut bridge.client, &bridge.routing).await;
            bridge.proxy_is_free().await;
            let (_, waited) = bridge.look().await;

            assert_eq!(waited, Duration::ZERO, "{request:?}");
            bridge.disconnect().await;
        });
    }
}

#[skuld::test]
fn a_look_that_could_not_read_the_network_leaves_an_owed_restart_as_it_was() {
    one_thread().block_on(async {
        let mut bridge = Bridge::connected(Lockdown::TickedWhileConnected).await;
        bridge.routing.fail_lockdown.store(true, Ordering::SeqCst);
        bridge.set_network(Some(over_ipv4(8)));
        bridge.look_and_act().await;
        let owed = (ConnectionState::Reconnecting, "error".to_owned());
        assert_eq!(bridge.told().await, owed, "setup");

        bridge.set_network(None);
        // The one right after the try, and one that the pace allows a restart at.
        bridge.look_and_act().await;
        bridge.look_and_act().await;

        assert_eq!(bridge.told().await, owed);
        assert_eq!(bridge.stops(), 0);
        bridge.disconnect().await;
    });
}

// Every order =========================================================================================================

/// Where in a restart an event comes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    BeforeTheLook,
    /// The driver has read the network and not acted on it.
    AfterTheLook,
    AsTheBlockGoesUp,
    AsTheOldTunnelGoes,
    AsTheProxyStarts,
    OnceTheRoutesAreIn,
    /// The driver has acted and not looked at what that left.
    AfterTheTry,
}

impl Place {
    const ALL: [Self; 7] = [
        Self::BeforeTheLook,
        Self::AfterTheLook,
        Self::AsTheBlockGoesUp,
        Self::AsTheOldTunnelGoes,
        Self::AsTheProxyStarts,
        Self::OnceTheRoutesAreIn,
        Self::AfterTheTry,
    ];
}

#[derive(Debug, Clone, Copy)]
struct Row {
    lockdown: Lockdown,
    first_start_fails: bool,
    events: [Option<(Place, Event)>; 2],
}

/// What the checks go by. The checks within a step run where the mocks call them.
struct Course {
    row: Row,
    client: Option<TestClient>,
    router: axum::Router,
    connection: Connection,
    proxy: Arc<MockProxyState>,
    routing: Arc<MockRoutingState>,
    /// Those of the row that have not come yet.
    to_come: Vec<(Place, Event)>,
    under_way: Vec<JoinHandle<()>>,
    /// What lasts for two rounds, and how many are left.
    lasting: Vec<(Event, u32)>,
    /// A person has lifted the block since the connect.
    lifted: bool,
    /// The last start that reached the proxy found Lockdown on, and nobody has lifted a block since.
    last_start_blocks: bool,
    requested: bool,
    wrong: Vec<String>,
}

type SharedCourse = Arc<StdMutex<Course>>;

impl Course {
    fn in_force(&self) -> bool {
        *self.routing.cover_presence.lock().unwrap() == CoverPresence::Live
    }

    /// Within a restart, past the point where the old tunnel keeps the traffic in if `tunnel_is_gone`.
    fn check(&mut self, place: Place, tunnel_is_gone: bool) {
        let state = self.connection.report().state;
        if state != ConnectionState::Reconnecting {
            self.wrong.push(format!("{place:?}: told as {state:?}"));
        }
        let wants_a_block = self.row.lockdown != Lockdown::Off && !self.lifted;
        if wants_a_block && tunnel_is_gone && !self.in_force() {
            self.wrong.push(format!("{place:?}: nothing blocks"));
        }
    }

    fn begins(&mut self, event: Event) {
        self.lifted |= event.lifts_the_block();
        self.last_start_blocks &= !event.lifts_the_block();
    }

    fn has_come(&mut self, event: Event) {
        self.requested |= event.is_a_request();
        // It can have lifted the block after the start that it overlaps with looked.
        self.last_start_blocks &= !event.lifts_the_block();
        if event.lasts() {
            self.lasting.push((event, 2));
        }
    }

    fn take(&mut self, place: Place) -> Vec<Event> {
        let (now, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.to_come)
            .into_iter()
            .partition(|(at, _)| *at == place);
        self.to_come = later;
        let now: Vec<_> = now.into_iter().map(|(_, event)| event).collect();
        now.iter().for_each(|event| self.begins(*event));
        now
    }
}

/// Lets the events of `place` come, one after the other.
async fn let_come(course: SharedCourse, events: Vec<Event>) {
    for event in events {
        let (client, router, routing) = {
            let mut course = course.lock().unwrap();
            (course.client.take(), course.router.clone(), Arc::clone(&course.routing))
        };
        let mut client = match client {
            Some(client) => client,
            None => TestClient::without_socket(router).await,
        };
        event.send(&mut client, &routing).await;
        let mut course = course.lock().unwrap();
        course.client = Some(client);
        course.has_come(event);
    }
}

/// For a mock that is at `place` in a step of the restart.
fn pass(course: &SharedCourse, place: Place, tunnel_is_gone: bool) {
    let events = {
        let mut now = course.lock().unwrap();
        now.check(place, tunnel_is_gone);
        now.take(place)
    };
    if !events.is_empty() {
        let task = tokio::spawn(let_come(Arc::clone(course), events));
        course.lock().unwrap().under_way.push(task);
    }
}

fn pass_each_block(course: &SharedCourse) {
    let (routing, next) = (Arc::clone(&course.lock().unwrap().routing), Arc::clone(course));
    routing.on_next_cover_install(move || {
        pass_each_block(&next);
        pass(&next, Place::AsTheBlockGoesUp, false);
    });
}

impl Row {
    /// What was wrong, and the events that never came.
    async fn run(self) -> (Vec<String>, Vec<(Place, Event)>) {
        let mut bridge = Bridge::connected(self.lockdown).await;
        let course = Arc::new(StdMutex::new(Course {
            row: self,
            client: None,
            router: bridge.router.clone(),
            connection: bridge.connection.clone(),
            proxy: Arc::clone(&bridge.proxy),
            routing: Arc::clone(&bridge.routing),
            to_come: self.events.into_iter().flatten().collect(),
            under_way: Vec::new(),
            lasting: Vec::new(),
            lifted: false,
            last_start_blocks: false,
            requested: false,
            wrong: Vec::new(),
        }));
        pass_each_block(&course);
        let at = Arc::clone(&course);
        *bridge.routing.on_teardown.lock().unwrap() =
            Some(Box::new(move || pass(&at, Place::AsTheOldTunnelGoes, true)));
        let at = Arc::clone(&course);
        bridge
            .routing
            .after_next_install(move || pass(&at, Place::OnceTheRoutesAreIn, true));
        let fails = AtomicBool::new(self.first_start_fails);
        let (at, dir) = (Arc::clone(&course), bridge.dir.path().to_owned());
        *bridge.on_start.lock().unwrap() = Some(Box::new(move || {
            let proxy = {
                let mut now = at.lock().unwrap();
                now.last_start_blocks = lockdown_state::load_intent(&dir) == lockdown_state::Intent::On;
                Arc::clone(&now.proxy)
            };
            proxy
                .fail_start
                .store(fails.swap(false, Ordering::SeqCst), Ordering::SeqCst);
            pass(&at, Place::AsTheProxyStarts, true);
        }));
        bridge.set_network(Some(over_ipv4(8)));

        let began = Instant::now();
        loop {
            between_steps(&bridge, &course, Place::BeforeTheLook).await;
            let requested = std::mem::take(&mut course.lock().unwrap().requested);
            let (live, waited) = bridge.look().await;
            if requested && waited > Duration::ZERO {
                let wrong = format!("a request waited {waited:?} for a look");
                course.lock().unwrap().wrong.push(wrong);
            }

            between_steps(&bridge, &course, Place::AfterTheLook).await;
            let overtaken = course.lock().unwrap().requested;
            let found_it = live.default_routes == Some(over_ipv4(8));
            bridge.driver.act(live).await;
            let is_new = bridge.stops() > 0 && bridge.state() == ConnectionState::Connected;
            if found_it && !overtaken && !is_new {
                let tunnel_is_gone = bridge.stops() > 0;
                course.lock().unwrap().check(Place::AfterTheTry, tunnel_is_gone);
            }
            between_steps(&bridge, &course, Place::AfterTheTry).await;

            restore(&bridge, &course);
            let over = {
                let course = course.lock().unwrap();
                course.lasting.is_empty() && !course.requested
            };
            if over && bridge.stops() > 0 && bridge.state() == ConnectionState::Connected {
                break;
            }
            if began.elapsed() > AN_HOUR {
                let wrong = format!("never connected again: {:?}", bridge.state());
                course.lock().unwrap().wrong.push(wrong);
                break;
            }
        }

        let answer = {
            let mut course = course.lock().unwrap();
            if course.last_start_blocks && !course.in_force() {
                course.wrong.push("connected again: nothing blocks".into());
            }
            let port = {
                let config = bridge.proxy.last_config.lock().unwrap();
                config.as_ref().unwrap().server[0].config.addr().port()
            };
            // What comes within the start that succeeds can be too late for it, and that session runs on.
            let was_in_time = self.events.iter().flatten().any(|(place, event)| {
                *event == Event::Settings && matches!(place, Place::BeforeTheLook | Place::AfterTheLook)
            });
            if was_in_time && port != OTHER_PORT {
                course.wrong.push(format!("connected again to port {port}"));
            }
            (std::mem::take(&mut course.wrong), std::mem::take(&mut course.to_come))
        };
        bridge.disconnect().await;
        answer
    }
}

/// Lets the events come that were begun within the last step, and then those of `place`, before the driver goes on.
async fn between_steps(bridge: &Bridge, course: &SharedCourse, place: Place) {
    let (under_way, events) = {
        let mut course = course.lock().unwrap();
        (std::mem::take(&mut course.under_way), course.take(place))
    };
    for task in under_way {
        task.await.unwrap();
    }
    let_come(Arc::clone(course), events).await;
    bridge.proxy_is_free().await;
}

/// Ends what has lasted for its rounds.
fn restore(bridge: &Bridge, course: &SharedCourse) {
    course.lock().unwrap().lasting.retain_mut(|(event, rounds)| {
        *rounds -= 1;
        if *rounds > 0 {
            return true;
        }
        match event {
            Event::FailedBlock => bridge.routing.fail_lockdown.store(false, Ordering::SeqCst),
            Event::UnreadableNetwork => bridge.set_network(Some(over_ipv4(8))),
            other => unreachable!("{other:?} does not last"),
        }
        false
    });
}

/// Returns the events that came in some row.
fn assert_rows(rows: Vec<Row>) -> Vec<(Place, Event)> {
    let run_all = |rows: &[Row]| {
        let (mut wrong, mut came) = (Vec::new(), Vec::new());
        for row in rows {
            let (found, never_came) = one_thread().block_on(row.run());
            wrong.extend(found.into_iter().map(|what| format!("{row:?}: {what}")));
            let events = row.events.into_iter().flatten();
            came.extend(events.filter(|event| !never_came.contains(event)));
        }
        (wrong, came)
    };
    // A row spends its time on files. Each has its own runtime, so its own clock.
    let (wrong, came): (Vec<_>, Vec<_>) = std::thread::scope(|scope| {
        let parts: Vec<_> = rows
            .chunks(rows.len().div_ceil(8))
            .map(|part| scope.spawn(move || run_all(part)))
            .collect();
        parts.into_iter().map(|part| part.join().unwrap()).unzip()
    });
    let wrong = wrong.concat();
    assert!(wrong.is_empty(), "{} are wrong:\n{}", wrong.len(), wrong.join("\n"));
    came.concat()
}

fn every_event() -> impl Iterator<Item = (Place, Event)> {
    Place::ALL
        .into_iter()
        .flat_map(|place| Event::ALL.map(|event| (place, event)))
}

/// With Lockdown on something blocks from the decision to restart until the new session, unless a person lifted it. A
/// request to try is followed by a look without a wait. Nothing says Connected while a restart is owed.
#[skuld::test]
fn a_restart_keeps_its_promises_whatever_happens_between_two_of_its_steps() {
    let mut rows = Vec::new();
    for (lockdown, first_start_fails) in [
        (Lockdown::Off, false),
        (Lockdown::BeforeTheConnect, true),
        (Lockdown::TickedWhileConnected, false),
        (Lockdown::TickedWhileConnected, true),
    ] {
        rows.extend(every_event().map(|event| Row {
            lockdown,
            first_start_fails,
            events: [Some(event), None],
        }));
    }
    let came = assert_rows(rows);
    for (place, event) in every_event() {
        assert!(came.contains(&(place, event)), "no row had {event:?} at {place:?}");
    }
}

#[skuld::test]
fn a_restart_keeps_its_promises_when_a_person_asks_while_it_cannot_go_on() {
    let hindrances = every_event().filter(|(place, event)| {
        event.lasts()
            && matches!(
                place,
                Place::BeforeTheLook | Place::AsTheBlockGoesUp | Place::AfterTheTry
            )
    });
    let rows = hindrances.flat_map(|hindrance| {
        let requests = every_event().filter(|(_, event)| event.is_a_request());
        requests.map(move |request| Row {
            lockdown: Lockdown::TickedWhileConnected,
            first_start_fails: true,
            events: [Some(hindrance), Some(request)],
        })
    });
    assert_rows(rows.collect());
}
