use super::*;
use crate::bridge_state::ServiceState;
use crate::setup::BridgeInstallStatus;
use crate::state::state_tests::a_broken_exchange;
use hole_common::protocol::ConnectionState;

fn id(id: &str) -> AttemptId {
    id.parse().unwrap()
}

/// What the person asked for, under this id.
pub(crate) fn ask_as(asks: &Asks, ask: Ask, attempt: &str) -> Asked {
    asks.ask_with_id(ask, id(attempt))
}

fn a_change(asks: &Asks) -> AskedChange {
    asks.ask_change(Change::Settings, None)
}

/// Whether a request waits for the person.
pub(crate) fn is_asking(asks: &Asks) -> bool {
    let registry = asks.registry();
    let asking = |entry: &Entry| matches!(entry.request, Request::Change(_, ChangeStage::Asking));
    registry.entries.values().any(asking)
}

/// The ids an Unblock asked for now names.
pub(crate) fn names(asks: &Asks) -> Vec<String> {
    asks.ask_unblock().supersedes.iter().map(AttemptId::to_string).collect()
}

/// The ids of the requests that were taken back and have not ended.
pub(crate) fn taken_back(asks: &Asks) -> Vec<String> {
    let registry = asks.registry();
    let taken_back = registry
        .entries
        .iter()
        .filter(|(_, entry)| entry.withdrawn.is_cancelled());
    taken_back.map(|(id, _)| id.to_string()).collect()
}

/// A future that is polled as an executor would: only a wake-up says that polling it again is worth while.
pub(crate) struct Task<F> {
    future: std::pin::Pin<Box<F>>,
    woken: Arc<Woken>,
}

#[derive(Default)]
struct Woken(std::sync::atomic::AtomicBool);

impl std::task::Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

impl<F: std::future::Future> Task<F> {
    pub(crate) fn spawn(future: F) -> Self {
        Self {
            future: Box::pin(future),
            woken: Arc::default(),
        }
    }

    pub(crate) fn poll(&mut self) -> std::task::Poll<F::Output> {
        self.woken.0.store(false, std::sync::atomic::Ordering::SeqCst);
        let waker = Arc::clone(&self.woken).into();
        self.future.as_mut().poll(&mut std::task::Context::from_waker(&waker))
    }

    pub(crate) fn into_future(self) -> std::pin::Pin<Box<F>> {
        self.future
    }

    pub(crate) fn is_woken(&self) -> bool {
        self.woken.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// An entry ends with its [`Asked`], unless the bridge may still have to read the request.
#[skuld::test]
fn an_unblock_names_what_has_not_ended() {
    type Way = fn(&mut Asked);
    let ways: [(&str, Way, bool); 4] = [
        ("never let out", |_| {}, false),
        ("dropped under way", |asked| asked.let_out().unwrap(), true),
        (
            "answered",
            |asked| {
                asked.let_out().unwrap();
                asked.came_back(SendEnd::Answered);
            },
            false,
        ),
        (
            "its answer was lost",
            |asked| {
                asked.let_out().unwrap();
                asked.came_back(SendEnd::MayStillArrive);
            },
            true,
        ),
    ];
    for (way, live, named) in ways {
        let asks = Asks::default();
        let mut asked = ask_as(&asks, Ask::Connect, "a");
        live(&mut asked);
        drop(asked);
        assert_eq!(!names(&asks).is_empty(), named, "{way}");
    }
}

/// An Unblock turns Lockdown off itself, and one that fails must not have taken back the click that would have.
#[skuld::test]
fn an_unblock_and_a_lockdown_off_leave_each_other_alone() {
    let asks = Asks::default();
    let mut before = asks.ask(Ask::LockdownOff);
    let unblock = asks.ask_unblock();
    let after = asks.ask(Ask::LockdownOff);

    assert!(unblock.supersedes.is_empty());
    assert_eq!(before.let_out(), Ok(()));
    drop(before);
    assert!(Task::spawn(after.earlier_over()).poll().is_ready());
}

#[skuld::test]
fn a_withdrawn_request_is_not_let_out() {
    let asks = Asks::default();
    let mut before = asks.ask(Ask::Connect);
    let _unblock = asks.ask_unblock();
    let mut after = asks.ask(Ask::Connect);
    assert_eq!(before.let_out(), Err(Withdrawn));
    assert_eq!(after.let_out(), Ok(()));
}

/// The ids of the Connects that an Exit asked for now names to the bridge.
fn begin_exit(asks: &Asks) -> Vec<String> {
    let let_out = asks.begin_exit(|| {}).expect("no exit is under way");
    let_out.iter().map(AttemptId::to_string).collect()
}

/// How an Exit has ended, or `None` while it waits. An executor polls it again only when it is woken, so it is first
/// polled here before `change` and then only if that woke it.
fn exit_after(asks: &Asks, change: impl FnOnce()) -> (Option<&'static str>, Option<&'static str>) {
    let mut exit = Task::spawn(async { asks.exit_ended(async || true, || "given up", || "goes").await.0 });
    if let std::task::Poll::Ready(ended) = exit.poll() {
        return (Some(ended), None);
    }
    change();
    if !exit.is_woken() {
        return (None, None);
    }
    match exit.poll() {
        std::task::Poll::Ready(ended) => (None, Some(ended)),
        std::task::Poll::Pending => (None, None),
    }
}

/// The bridge must not be told to cancel an update, nor a "Lockdown on" that an Unblock takes back there.
#[skuld::test]
fn an_exit_names_only_connects_to_the_bridge() {
    let asks = Asks::default();
    let mut lockdown = ask_as(&asks, Ask::LockdownOn, "lockdown");
    lockdown.let_out().unwrap();
    let _unblock = asks.ask_unblock();
    let mut connect = ask_as(&asks, Ask::Connect, "connect");
    let mut lockdown = ask_as(&asks, Ask::LockdownOn, "lockdown-2");
    let mut update = asks.ask_update();
    connect.let_out().unwrap();
    lockdown.let_out().unwrap();
    update.let_out().unwrap();

    assert_eq!(begin_exit(&asks), ["connect"]);
}

/// An update is the Exit's to take back until the bridge has been asked to install it.
#[skuld::test]
fn an_exit_takes_back_an_update_that_is_not_let_out() {
    let asks = Asks::default();
    let mut before = asks.ask_update();
    begin_exit(&asks);
    let mut during = asks.ask_update();

    assert_eq!(before.let_out(), Err(Withdrawn));
    assert_eq!(during.let_out(), Err(Withdrawn));
    assert_eq!(exit_after(&asks, || {}), (Some("goes"), None));
}

#[skuld::test]
fn an_exit_waits_for_the_answer_to_an_update_and_not_for_its_message() {
    let asks = Asks::default();
    let mut update = asks.ask_update();
    update.let_out().unwrap();
    begin_exit(&asks);

    let ended = exit_after(&asks, || assert!(!update.came_back(Some("no room"))));

    assert_eq!(ended, (None, Some("goes")));
}

/// What is clicked once nothing is open is taken by an Exit that waits for it, or is not taken: it is never taken and
/// lost.
#[skuld::test]
fn nothing_is_taken_once_an_exit_has_ended() {
    let asks = Asks::default();
    begin_exit(&asks);
    let last = asks.ask(Ask::LockdownOff);
    let in_time = std::cell::Cell::new(None);
    let ended = exit_after(&asks, || {
        in_time.set(Some(asks.ask(Ask::LockdownOff)));
        drop(last);
    });
    assert_eq!(ended, (None, None), "it waits for the one clicked in time");
    let in_time = in_time.take();
    assert_eq!(exit_after(&asks, || drop(in_time)), (None, Some("goes")));

    assert_eq!(asks.ask(Ask::LockdownOff).let_out(), Err(Withdrawn));
    assert_eq!(asks.ask_unblock().request(), None);
    assert!(asks.begin_exit(|| panic!("the app is going")).is_none());
}

/// The app stays, so what is clicked after a failed Exit is carried out, a second Exit included.
#[skuld::test]
fn a_failure_ends_the_exit_and_the_app_takes_clicks_again() {
    type Fail = fn(&Asks) -> Message;
    let failures: [(&str, Fail); 3] = [
        ("a change of the settings", |asks| a_change(asks).failed()),
        ("a change of Lockdown", |asks| asks.ask(Ask::LockdownOff).failed()),
        ("an Unblock", |asks| asks.ask_unblock().failed()),
    ];
    for (what, fail) in failures {
        let asks = Asks::default();
        begin_exit(&asks);
        let still_open = asks.ask(Ask::LockdownOff);

        // The person has not closed the message, and another request is open.
        let told = std::cell::Cell::new(None);
        let ended = exit_after(&asks, || told.set(Some(fail(&asks))));

        assert_eq!(ended, (None, Some("given up")), "{what}");
        assert!(told.take().unwrap().ends_exit(), "{what}");
        assert!(!still_open.is_withdrawn(), "{what}");
        assert_eq!(asks.ask(Ask::Connect).let_out(), Ok(()), "{what}");
        drop(still_open);
        begin_exit(&asks);
        assert_eq!(exit_after(&asks, || {}), (Some("goes"), None), "{what}");
    }
}

#[skuld::test]
fn a_failure_without_an_exit_ends_none() {
    let asks = Asks::default();
    assert!(!asks.ask(Ask::LockdownOff).failed().ends_exit());
    begin_exit(&asks);
    let unblock = asks.ask_unblock();
    assert!(!unblock.unanswered().ends_exit());
    assert_eq!(exit_after(&asks, || drop(unblock)), (None, Some("goes")));
}

/// The app has each of them from the click on, also those that wait for an earlier one.
#[skuld::test]
fn an_exit_waits_for_the_changes_of_a_page_that_is_gone() {
    let asks = Asks::default();
    let change = || asks.ask_change(Change::Settings, Some("dashboard-1"));
    let mut changes = vec![change(), change()];
    assert!(asks.page_gone("dashboard-1").is_empty());
    begin_exit(&asks);
    // A last click, in a dashboard opened since.
    changes.push(asks.ask_change(Change::Settings, Some("dashboard-2")));

    while let Some(last) = changes.pop() {
        assert!(!last.is_withdrawn());
        let (at_once, after) = exit_after(&asks, || drop(last));
        assert_eq!(at_once, None);
        assert_eq!(after, changes.is_empty().then_some("goes"));
    }
}

/// Each click, and the clicks after it that wait for it.
#[skuld::test]
fn a_change_holds_back_the_later_ones_of_its_kind_and_a_connect() {
    let waiting = |first: Change, then: &dyn Fn(&Asks) -> bool| {
        let asks = Asks::default();
        let _first = asks.ask_change(first, None);
        then(&asks)
    };
    let connect = |asks: &Asks| {
        let connect = asks.ask(Ask::Connect);
        let waits = Task::spawn(connect.earlier_over()).poll().is_pending();
        waits
    };
    let change = |kind: Change| {
        move |asks: &Asks| {
            let change = asks.ask_change(kind, None);
            let waits = Task::spawn(change.earlier_changes_over()).poll().is_pending();
            waits
        }
    };
    use Change::*;
    let rows = [
        (Settings, [true, true, false, true]),
        (Import, [true, true, false, true]),
        (Theme, [false, false, true, false]),
    ];
    for (first, expected) in rows {
        let waits = [
            waiting(first, &change(Settings)),
            waiting(first, &change(Import)),
            waiting(first, &change(Theme)),
            waiting(first, &connect),
        ];
        assert_eq!(waits, expected, "{first:?}: Settings, Import, Theme, Connect");
    }
}

/// Each way a change ends lets the next one go, and the order is that of the clicks.
#[skuld::test]
fn changes_go_in_the_order_of_their_clicks() {
    let asks = Asks::default();
    let (first, second, third) = (a_change(&asks), a_change(&asks), a_change(&asks));
    second.asks_the_person().unwrap();
    let mut second_goes = Task::spawn(second.earlier_changes_over());
    let mut third_goes = Task::spawn(third.earlier_changes_over());
    assert!(Task::spawn(first.earlier_changes_over()).poll().is_ready());
    assert!(second_goes.poll().is_pending() && third_goes.poll().is_pending());

    drop(first);

    assert!(second_goes.poll().is_ready());
    assert!(third_goes.poll().is_pending(), "the second is still open");
    begin_exit(&asks);
    assert!(second.is_withdrawn(), "an Exit takes back a question");
    assert!(third_goes.is_woken());
    assert!(third_goes.poll().is_ready());
}

fn texts(told: impl IntoIterator<Item = (String, Message)>) -> Vec<String> {
    told.into_iter().map(|(text, _)| text).collect()
}

/// A failure is its page's to show until that goes, and then the app's: a page that comes later in the window did not make
/// the change.
#[skuld::test]
fn a_failure_is_shown_by_its_page_or_by_the_app() {
    let asks = Asks::default();
    let change = |page| asks.ask_change(Change::Theme, page);
    let fail = |asked: &AskedChange, text: &str| asked.tell_in_page(text, asked.failed()).ok();
    let (shown, not_shown, late) = (
        change(Some("dashboard-1")),
        change(Some("dashboard-1")),
        change(Some("dashboard-1")),
    );
    let elsewhere = change(Some("dashboard-2"));
    let confirmed = fail(&shown, "shown").unwrap();
    fail(&not_shown, "first").unwrap();
    asks.tell_in_page("dashboard-1", "second");
    let of_the_other = fail(&elsewhere, "elsewhere").unwrap();
    drop((shown, not_shown));
    assert_eq!(texts(asks.take_from_page(confirmed)), ["shown"]);

    assert_eq!(texts(asks.page_gone("dashboard-1")), ["first", "second"]);

    assert_eq!(fail(&late, "late"), None, "the page is gone");
    assert_eq!(fail(&change(None), "imported"), None, "it has no page");
    assert!(asks.page_gone("dashboard-1").is_empty(), "each is told once");
    assert_eq!(texts(asks.take_from_page(of_the_other)), ["elsewhere"]);
    assert!(asks.take_from_page(of_the_other).is_none());
}

/// The successor would know nothing of it.
#[skuld::test]
fn a_relaunch_waits_until_the_page_has_shown_a_failure() {
    let asks = Asks::default();
    let asked = asks.ask_change(Change::Theme, Some("dashboard-1"));
    let id = asked.tell_in_page("no room", asked.failed()).unwrap();
    drop(asked);
    let mut ended = Task::spawn(asks.ended());
    assert!(ended.poll().is_pending());

    drop(asks.take_from_page(id));

    assert!(ended.is_woken());
    assert!(ended.poll().is_ready());
}

#[skuld::test]
fn an_exit_takes_back_a_change_that_waits_for_the_person() {
    let asks = Asks::default();
    let before = a_change(&asks);
    before.asks_the_person().unwrap();
    assert!(is_asking(&asks));
    begin_exit(&asks);
    let during = a_change(&asks);
    assert!(!during.is_withdrawn());

    assert_eq!(during.asks_the_person(), Err(Withdrawn));
    assert_eq!(before.answered(), Err(Withdrawn));
    assert_eq!(exit_after(&asks, || {}), (Some("goes"), None));
}

#[skuld::test]
fn an_unblock_leaves_a_change_of_the_settings_alone() {
    let asks = Asks::default();
    let change = a_change(&asks);
    assert!(asks.ask_unblock().supersedes.is_empty());
    assert!(!change.is_withdrawn());
}

#[skuld::test]
fn a_second_exit_joins_the_first() {
    let asks = Asks::default();
    begin_exit(&asks);
    assert!(asks.begin_exit(|| panic!("an exit is under way")).is_none());
}

/// Each thing that a relaunch waits for, and what ends it.
#[skuld::test]
fn a_relaunch_waits_for_what_is_open_and_takes_nothing_after() {
    type Open = fn(&Asks) -> Box<dyn std::any::Any>;
    let opens: [(&str, Open); 6] = [
        ("a Connect", |asks| Box::new(asks.ask(Ask::Connect))),
        ("a change of Lockdown", |asks| Box::new(asks.ask(Ask::LockdownOn))),
        ("an Unblock", |asks| Box::new(asks.ask_unblock())),
        ("an update", |asks| Box::new(asks.ask_update())),
        ("a change of the settings", |asks| Box::new(a_change(asks))),
        ("a message", |asks| Box::new(asks.ask(Ask::LockdownOff).failed())),
    ];
    for (what, open) in opens {
        let asks = Asks::default();
        let open = open(&asks);
        let mut ended = Task::spawn(asks.ended());
        let mut closed = Task::spawn(asks.close_for_relaunch(|| true, || {}));
        assert!(ended.poll().is_pending() && closed.poll().is_pending(), "{what}");

        drop(open);

        assert!(ended.is_woken() && closed.is_woken(), "{what}");
        assert!(ended.poll().is_ready(), "{what}");
        assert_eq!(closed.poll(), std::task::Poll::Ready(true), "{what}");
        assert_eq!(asks.ask(Ask::Connect).let_out(), Err(Withdrawn), "{what}");
        assert_eq!(asks.ask_unblock().request(), None, "{what}");
    }
}

/// Nobody acts on a request whose task was dropped while the bridge had it.
#[skuld::test]
fn a_relaunch_does_not_wait_for_a_request_that_nobody_holds() {
    let asks = Asks::default();
    let mut dropped = ask_as(&asks, Ask::Connect, "dropped");
    dropped.let_out().unwrap();
    drop(dropped);

    let mut closed = Task::spawn(asks.close_for_relaunch(|| true, || {}));

    assert_eq!(closed.poll(), std::task::Poll::Ready(true));
}

/// Also one that comes after the relaunch has closed, whose failure would leave an app that takes nothing.
#[skuld::test]
fn an_exit_overtakes_a_relaunch() {
    let asks = Asks::default();
    let open = asks.ask(Ask::LockdownOn);
    let mut closed = Task::spawn(asks.close_for_relaunch(|| true, || {}));
    assert!(closed.poll().is_pending());
    begin_exit(&asks);
    assert!(closed.is_woken());
    assert_eq!(closed.poll(), std::task::Poll::Ready(false));
    drop((closed, open));

    let asks = Asks::default();
    let mut closed = Task::spawn(asks.close_for_relaunch(|| true, || {}));
    assert_eq!(closed.poll(), std::task::Poll::Ready(true));
    begin_exit(&asks);
    let unblock = asks.ask_unblock();
    assert!(unblock.request().is_some());
    let failed = unblock.failed();
    assert_eq!(exit_after(&asks, || {}), (Some("given up"), None));
    drop(failed);
    assert_eq!(asks.ask(Ask::Connect).let_out(), Ok(()));
}

/// What an Exit that is given up now leaves for the person to be told.
fn told_after_giving_up(asks: &Asks) -> Option<String> {
    drop(asks.ask(Ask::LockdownOff).failed());
    let std::task::Poll::Ready(((), untold)) =
        Task::spawn(asks.exit_ended(async || true, || (), || panic!("it goes"))).poll()
    else {
        panic!("the exit waits");
    };
    untold.map(|untold| untold.into_message().0)
}

const GIVEN_UP: &str = "Hole did not exit, because something you had asked for failed. While it was about to close:\n";

/// Each request that an Exit takes back, before it or during it. The app stays, and nothing else tells of them.
#[skuld::test]
fn what_an_exit_took_back_is_told_once_it_is_given_up() {
    type Open = fn(&Asks) -> Box<dyn std::any::Any>;
    fn asking(asks: &Asks, change: Change) -> Box<dyn std::any::Any> {
        let asked = asks.ask_change(change, None);
        let _ = asked.asks_the_person();
        Box::new(asked)
    }
    let rows: [(Open, &str); 5] = [
        (|asks| Box::new(asks.ask(Ask::Connect)), "The connect was cancelled."),
        (|asks| Box::new(asks.ask_update()), "The update was not installed."),
        (
            |asks| asking(asks, Change::Settings),
            "A change of the settings was not saved.",
        ),
        (|asks| asking(asks, Change::Import), "A file was not imported."),
        (|asks| asking(asks, Change::Theme), "The theme was not saved."),
    ];
    for (open, text) in rows {
        let asks = Asks::default();
        let before = open(&asks);
        begin_exit(&asks);
        let during = open(&asks);

        let told = told_after_giving_up(&asks);

        assert_eq!(told, Some(format!("{GIVEN_UP}\n\u{2022} {text} (2 times)")));
        drop((before, during));
        begin_exit(&asks);
        assert_eq!(told_after_giving_up(&asks), None, "{text} It is told once");
    }
}

/// The person took them back, or they are still carried out.
/// The person may never answer the prompt of the Disconnect. It can open before the Exit or during it.
#[skuld::test]
fn what_waits_behind_the_prompt_of_a_disconnect_is_taken_back_for_an_exit_and_told() {
    for prompt_first in [true, false] {
        let asks = Asks::default();
        let AskedDisconnect::Sent(disconnect) = asks.ask_disconnect() else {
            panic!("no other is under way");
        };
        let _behind = asks.ask(Ask::LockdownOn);
        if prompt_first {
            disconnect.waits_for_the_person(true);
        }
        begin_exit(&asks);
        let _clicked_later = asks.ask(Ask::LockdownOff);
        let mut exit = Task::spawn(asks.exit_ended(async || true, || "given up", || "goes"));
        assert_eq!(asks.registry().exit_waits(), !prompt_first);

        disconnect.waits_for_the_person(true);

        assert!(!asks.registry().exit_waits());
        drop(asks.fail());
        let std::task::Poll::Ready((ended, untold)) = exit.poll() else {
            panic!("it waits");
        };
        assert_eq!(ended, "given up");
        let (text, _told) = untold.unwrap().into_message();
        let lines: Vec<_> = text.lines().filter(|line| line.starts_with('\u{2022}')).collect();
        let expected = [
            "\u{2022} Lockdown was not turned on.",
            "\u{2022} Lockdown was not turned off.",
        ];
        assert_eq!(lines, expected, "prompt first: {prompt_first}");
    }
}

/// The helper ends without the person.
#[skuld::test]
fn what_waits_behind_the_helper_of_a_disconnect_is_waited_for_by_an_exit() {
    let asks = Asks::default();
    let AskedDisconnect::Sent(disconnect) = asks.ask_disconnect() else {
        panic!("no other is under way");
    };
    disconnect.waits_for_the_person(true);
    disconnect.waits_for_the_person(false);
    let lockdown = asks.ask(Ask::LockdownOn);

    begin_exit(&asks);

    assert!(asks.registry().exit_waits());
    drop(disconnect);
    assert!(asks.registry().exit_waits());
    drop(lockdown);
    assert!(!asks.registry().exit_waits());
}

/// Only what never left the app is undone without the bridge, and only if the app knows of no connection besides.
#[skuld::test]
async fn a_disconnect_without_the_bridge_is_done_if_all_it_took_back_was_still_in_the_app() {
    let connection = ClientError::Connection(std::io::ErrorKind::ConnectionRefused.into());
    let closed = ClientError::Closed(a_broken_exchange().await);
    let stopped = ServiceState::Managed(BridgeInstallStatus::Installed);
    // (the answer, whether the Stop did not get to the bridge, whether that was because none runs)
    let answers = [
        (Err(ClientError::Unavailable(stopped)), true, true),
        (Err(ClientError::Unavailable(ServiceState::Unreadable)), true, false),
        (
            Err(ClientError::Unavailable(ServiceState::Managed(
                BridgeInstallStatus::Running,
            ))),
            true,
            false,
        ),
        (Err(ClientError::StartRefused), true, true),
        (Err(ClientError::PermissionDenied), true, false),
        (Err(connection), true, false),
        (Err(closed), true, false),
        // The bridge may have the Stop.
        (Err(ClientError::Transport(a_broken_exchange().await)), false, false),
        (Err(ClientError::VersionMismatch { bridge: None }), false, false),
        (Ok(BridgeResponse::Ack), false, false),
    ];
    let disconnect = |connects: &[&str], state: Option<ConnectionState>, startup_choice_pending: bool| {
        let cell = ProxyStateCell::new();
        if let Some(state) = state {
            let no_cover = crate::state::state_tests::standing(hole_common::protocol::CoverPresence::Absent);
            cell.commit_status(state, None, false, no_cover, false);
        }
        cell.commit_startup_choice(startup_choice_pending);
        let asks = Asks::shown_in(cell);
        let mut open = Vec::new();
        for connect in connects {
            match *connect {
                "held" => open.push(ask_as(&asks, Ask::Connect, "held")),
                "let-out" => {
                    let mut asked = ask_as(&asks, Ask::Connect, "let-out");
                    asked.let_out().unwrap();
                    open.push(asked);
                }
                "answered" => {
                    let mut asked = ask_as(&asks, Ask::Connect, "answered");
                    asked.let_out().unwrap();
                    asked.came_back(SendEnd::Answered);
                    open.push(asked);
                }
                "unblocked" => {
                    open.push(ask_as(&asks, Ask::Connect, "unblocked"));
                    drop(asks.ask_unblock());
                }
                other => panic!("{other}"),
            }
        }
        match asks.ask_disconnect() {
            AskedDisconnect::Sent(disconnect) => disconnect,
            other => panic!("{other:?}"),
        }
    };
    use ConnectionState::{Connected, Connecting, Disconnecting, Stopped};
    let table: [(&[&str], Option<ConnectionState>, bool); 12] = [
        (&["held"], None, true),
        (&["held"], Some(Stopped), true),
        (&["unblocked", "held"], Some(Stopped), true),
        (&["held"], Some(Connected), false),
        (&["held"], Some(Connecting), false),
        (&["held"], Some(Disconnecting), false),
        (&["let-out"], Some(Stopped), false),
        (&["held", "let-out"], Some(Stopped), false),
        (&["answered"], Some(Stopped), false),
        (&["held", "answered"], Some(Stopped), false),
        (&["unblocked"], Some(Stopped), false),
        (&[], Some(Stopped), false),
    ];
    for (connects, state, done) in table {
        for startup_choice_pending in [false, true] {
            let disconnect = disconnect(connects, state, startup_choice_pending);
            for (answer, not_reached, none_runs) in &answers {
                // What the bridge does is not known before its first Status.
                let without_the_bridge = match state {
                    None => none_runs,
                    Some(_) => not_reached,
                };
                assert_eq!(
                    disconnect.is_done_after(answer),
                    done && *without_the_bridge && !startup_choice_pending,
                    "{connects:?} {state:?} {startup_choice_pending} {answer:?}"
                );
            }
        }
    }
}

#[skuld::test]
fn what_no_exit_took_back_is_not_told_with_it() {
    let asks = Asks::default();
    let disconnected = asks.ask(Ask::Connect);
    drop(asks.ask_disconnect());
    let unblocked = asks.ask(Ask::LockdownOn);
    drop(asks.ask_unblock());
    let kept = a_change(&asks);
    begin_exit(&asks);

    assert_eq!(told_after_giving_up(&asks), None);
    drop((disconnected, unblocked, kept));
}

/// A relaunch has closed the requests when an Exit overtakes it, and that Exit is given up.
#[skuld::test]
fn what_a_relaunch_refused_is_told_if_the_app_stays() {
    let asks = Asks::default();
    assert!(Task::spawn(asks.close_for_relaunch(|| true, || {})).poll().is_ready());
    drop(asks.ask(Ask::LockdownOff));
    drop(asks.ask_unblock());
    begin_exit(&asks);

    let told = told_after_giving_up(&asks).unwrap();

    let lines = "\n\u{2022} Lockdown was not turned off.\n\u{2022} The network was not unblocked.";
    assert_eq!(told, format!("{GIVEN_UP}{lines}"));
}

/// The person is being told, so the app is not replaced under the message.
#[skuld::test]
fn a_relaunch_waits_for_the_message_about_a_given_up_exit() {
    let asks = Asks::default();
    begin_exit(&asks);
    drop(asks.ask(Ask::Connect));
    drop(asks.ask(Ask::LockdownOff).failed());
    let std::task::Poll::Ready((_, untold)) = Task::spawn(asks.exit_ended(async || true, || (), || ())).poll() else {
        panic!("the exit waits");
    };
    let mut ended = Task::spawn(asks.ended());
    assert!(ended.poll().is_pending());

    drop(untold);

    assert!(ended.is_woken());
    assert!(ended.poll().is_ready());
}

/// What the app was to go for may end while the relaunch waits. The step that closes the requests asks for it.
#[skuld::test]
fn a_relaunch_that_has_lost_its_reason_closes_nothing() {
    let asks = Asks::default();
    let open = asks.ask(Ask::LockdownOn);
    let is_to_go = std::cell::Cell::new(true);
    let mut closed = Task::spawn(asks.close_for_relaunch(|| is_to_go.get(), || panic!("it does not go")));
    assert!(closed.poll().is_pending());
    is_to_go.set(false);
    drop(open);

    assert_eq!(closed.poll(), std::task::Poll::Ready(false));
    assert_eq!(asks.ask(Ask::Connect).let_out(), Ok(()));
}

#[path = "asked_tests/order_tests.rs"]
mod order_tests;
