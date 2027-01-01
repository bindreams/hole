//! What a request waits for, and what a Disconnect takes back.

use super::*;
use crate::handover::TakeOutcome;

/// What the person can click.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Click {
    Ask(Ask),
    Change(Change),
    Update,
    Disconnect,
    Unblock,
}

/// What is open after a click, until it is dropped. `earlier` tells whether it waits.
struct Open {
    _request: Box<dyn std::any::Any>,
    waits: bool,
}

impl Click {
    fn on(self, asks: &Asks) -> Open {
        let waits = |hold: &Hold| Task::spawn(hold.earlier.over()).poll().is_pending();
        let (request, waits): (Box<dyn std::any::Any>, bool) = match self {
            Self::Ask(ask) => {
                let asked = asks.ask(ask);
                let waits = waits(&asked.ticket.hold);
                (Box::new(asked), waits)
            }
            Self::Change(change) => {
                let asked = asks.ask_change(change, None);
                let waits = waits(&asked.0.hold);
                (Box::new(asked), waits)
            }
            Self::Update => {
                let asked = asks.ask_update();
                let waits = waits(&asked.0);
                (Box::new(asked), waits)
            }
            // They wait for nothing, by their types.
            Self::Disconnect => (Box::new(asks.ask_disconnect()), false),
            Self::Unblock => (Box::new(asks.ask_unblock()), false),
        };
        Open {
            _request: request,
            waits,
        }
    }
}

const CONNECT: Click = Click::Ask(Ask::Connect);
const LOCKDOWN_ON: Click = Click::Ask(Ask::LockdownOn);
const LOCKDOWN_OFF: Click = Click::Ask(Ask::LockdownOff);
const SETTINGS: Click = Click::Change(Change::Settings);
const THEME: Click = Click::Change(Change::Theme);

/// Of two clicks, the second waits for the first where both act on the same thing, unless the second has taken the first
/// back.
#[skuld::test]
fn a_click_waits_for_the_earlier_one_it_could_undo() {
    let then = [CONNECT, LOCKDOWN_ON, LOCKDOWN_OFF, SETTINGS, THEME, Click::Update];
    let rows = [
        (CONNECT, [true, true, true, false, false, false]),
        (LOCKDOWN_ON, [true, true, true, false, false, false]),
        (LOCKDOWN_OFF, [true, true, true, false, false, false]),
        (SETTINGS, [true, false, false, true, false, false]),
        (THEME, [false, false, false, false, true, false]),
        (Click::Update, [false; 6]),
        (Click::Disconnect, [true, true, true, false, false, false]),
        (Click::Unblock, [true, true, false, false, false, false]),
    ];
    for (first, expected) in rows {
        let waits = then.map(|second| {
            let asks = Asks::default();
            let _first = first.on(&asks);
            second.on(&asks).waits
        });
        assert_eq!(waits, expected, "{first:?}, then {then:?}");
    }
}

/// The click in the dashboard is there before its `start_proxy`.
#[skuld::test]
fn a_click_waits_for_a_dashboards_connect_that_its_page_has_not_sent() {
    let asks = Asks::default();
    asks.ask_in_window(id("a"), "dashboard-1");
    let later = asks.ask(Ask::LockdownOn);
    let mut goes = Task::spawn(later.earlier_over());
    assert!(goes.poll().is_pending());

    let connect = asks.claim(&id("a")).unwrap();
    assert!(goes.poll().is_pending(), "claimed, and not carried out");
    drop(connect);

    assert!(goes.is_woken());
    assert!(goes.poll().is_ready());
}

/// What was taken back before it was let out holds nothing up, whoever still keeps it. What the bridge may have does,
/// until its send has ended.
#[skuld::test]
fn a_connect_that_was_taken_back_is_waited_for_only_if_the_bridge_may_have_it() {
    for let_out in [false, true] {
        let asks = Asks::default();
        let mut before = asks.ask(Ask::Connect);
        if let_out {
            before.let_out().unwrap();
        }
        let later = asks.ask(Ask::LockdownOn);
        let mut goes = Task::spawn(later.earlier_over());
        assert!(goes.poll().is_pending());

        drop(asks.ask_disconnect());

        assert_eq!(goes.is_woken(), !let_out, "let out: {let_out}");
        drop(before);
        assert!(goes.poll().is_ready());
    }
}

fn sent(disconnect: AskedDisconnect) -> OpenDisconnect {
    match disconnect {
        AskedDisconnect::Sent(open) => open,
        other => panic!("{other:?}"),
    }
}

fn joined(disconnect: AskedDisconnect) -> JoinedDisconnect {
    match disconnect {
        AskedDisconnect::Joined(joined) => joined,
        other => panic!("{other:?}"),
    }
}

/// A Connect at each stage, and whether the Disconnect has to cancel it at the bridge.
#[skuld::test]
fn a_disconnect_takes_back_the_connects_before_it() {
    let with_helper = |asked: &Asked| {
        let handover = Arc::new(Handover::write(&asked.request()).unwrap());
        asked.ticket().hand_over(Arc::clone(&handover)).unwrap();
        handover
    };

    let asks = Asks::default();
    let mut unsent = ask_as(&asks, Ask::Connect, "unsent");
    let waiting = ask_as(&asks, Ask::Connect, "waiting");
    let permission = with_helper(&waiting);
    let claimed = ask_as(&asks, Ask::Connect, "claimed");
    let sent_by_helper = with_helper(&claimed);
    crate::handover::take(sent_by_helper.path()).unwrap();
    let mut let_out = ask_as(&asks, Ask::Connect, "let-out");
    let_out.let_out().unwrap();
    asks.ask_in_window(id("clicked"), "dashboard-1");
    let mut lockdown = asks.ask(Ask::LockdownOn);

    let disconnect = sent(asks.ask_disconnect());

    let mut named: Vec<_> = disconnect.let_out().iter().map(AttemptId::as_str).collect();
    named.sort_unstable();
    assert_eq!(named, ["claimed", "let-out"]);
    for connect in [&unsent, &waiting, &claimed, &let_out] {
        assert!(connect.is_withdrawn() && connect.is_disconnected(), "{connect:?}");
    }
    assert_eq!(unsent.let_out(), Err(Withdrawn));
    let found = crate::handover::take(permission.path()).unwrap();
    assert!(matches!(found, TakeOutcome::NotThere), "{found:?}");
    assert!(asks.claim(&id("clicked")).is_none());
    assert_eq!(lockdown.let_out(), Ok(()), "it is no Connect");
}

#[skuld::test]
fn a_connect_clicked_after_a_disconnect_is_not_taken_back_by_it() {
    let asks = Asks::default();
    let disconnect = asks.ask_disconnect();
    let mut connect = asks.ask(Ask::Connect);
    assert!(Task::spawn(connect.earlier_over()).poll().is_pending());

    drop(disconnect);

    assert!(Task::spawn(connect.earlier_over()).poll().is_ready());
    assert_eq!(connect.let_out(), Ok(()));
    assert!(!connect.is_disconnected());
}

/// It is one Disconnect, clicked in two places, and each place shows how it ended. What was clicked in between is taken
/// back all the same.
#[skuld::test]
fn a_disconnect_during_another_joins_it() {
    let asks = Asks::default();
    let first = sent(asks.ask_disconnect());
    let between = asks.ask(Ask::Connect);
    let mut second = Task::spawn(joined(asks.ask_disconnect()).ended());
    assert!(between.is_withdrawn());
    assert!(second.poll().is_pending());

    let result = Ok(ToggleOutcome::Incomplete("The network is still blocked.".to_owned()));
    first.end(&result);

    assert!(second.is_woken());
    assert_eq!(second.poll(), std::task::Poll::Ready(Some(result)));
    drop(sent(asks.ask_disconnect()));
}

#[skuld::test]
fn a_disconnect_that_breaks_off_leaves_nobody_waiting() {
    let asks = Asks::default();
    let first = sent(asks.ask_disconnect());
    let mut second = Task::spawn(joined(asks.ask_disconnect()).ended());
    assert!(second.poll().is_pending());

    drop(first);

    assert_eq!(second.poll(), std::task::Poll::Ready(None));
}

/// The app is not replaced while it disconnects, and takes no Disconnect once it goes.
#[skuld::test]
fn a_relaunch_waits_for_a_disconnect_and_then_takes_none() {
    let asks = Asks::default();
    let open = sent(asks.ask_disconnect());
    let mut closed = Task::spawn(asks.close_for_relaunch(|| true, || {}));
    assert!(closed.poll().is_pending());

    drop(open);

    assert_eq!(closed.poll(), std::task::Poll::Ready(true));
    assert!(matches!(asks.ask_disconnect(), AskedDisconnect::NotTaken));
}

/// What the tray and every dashboard show, from the click on, whatever the bridge has been told.
#[skuld::test]
fn the_app_shows_what_it_does_to_the_connection() {
    use OwnChange::{Connecting, Disconnecting};
    let cell = ProxyStateCell::new();
    let asks = Asks::shown_in(cell.clone());
    let shown = || cell.snapshot().own;
    assert_eq!(shown(), None);

    asks.ask_in_window(id("a"), "dashboard-1");
    assert_eq!(shown(), Some(Connecting), "clicked in a dashboard");
    let mut connect = asks.claim(&id("a")).unwrap();
    connect.let_out().unwrap();
    assert_eq!(shown(), Some(Connecting), "sent");
    asks.cancel(&id("a"));
    assert_eq!(shown(), Some(Connecting), "taken back, and the bridge has it");

    let disconnect = asks.ask_disconnect();
    assert_eq!(shown(), Some(Disconnecting));
    let later = asks.ask(Ask::Connect);
    assert_eq!(shown(), Some(Connecting), "asked for last");
    drop(later);
    assert_eq!(shown(), Some(Disconnecting));
    drop(connect);
    drop(disconnect);
    assert_eq!(shown(), None);

    drop(asks.ask(Ask::LockdownOn));
    let unsent = ask_as(&asks, Ask::Connect, "b");
    asks.cancel(&id("b"));
    assert_eq!(shown(), None, "taken back before it was sent");
    drop(unsent);
}

/// The dashboard shows the failure from this number on, and nothing told later may say that the app still connects.
#[skuld::test]
fn a_connect_that_has_failed_is_under_way_no_more() {
    let cell = ProxyStateCell::new();
    let asks = Asks::shown_in(cell.clone());
    let mut connect = asks.ask(Ask::Connect);

    let failure = ToggleFailure::of(&mut connect, "no");

    let shown = cell.snapshot();
    assert_eq!((shown.seq, shown.own), (failure.state_seq, None));
    drop(connect);
    assert_eq!(cell.snapshot(), shown);
}
