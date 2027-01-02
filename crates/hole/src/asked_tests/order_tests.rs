//! What a request waits for, and what a Disconnect takes back.

use super::*;
use crate::handover::TakeOutcome;
use crate::state::ShownConnection;
use crate::toggle::ToggleOutcome;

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
    let mut sending = ask_as(&asks, Ask::Connect, "sending");
    sending.sending().unwrap();
    let waiting = ask_as(&asks, Ask::Connect, "waiting");
    let permission = with_helper(&waiting);
    let claimed = ask_as(&asks, Ask::Connect, "claimed");
    let sent_by_helper = with_helper(&claimed);
    crate::handover::take(sent_by_helper.path()).unwrap();
    let mut let_out = ask_as(&asks, Ask::Connect, "let-out");
    let_out.let_out().unwrap();
    let mut lockdown = asks.ask(Ask::LockdownOn);

    let disconnect = sent(asks.ask_disconnect());

    let mut named: Vec<_> = disconnect.let_out().iter().map(AttemptId::as_str).collect();
    named.sort_unstable();
    assert_eq!(named, ["claimed", "let-out"]);
    for connect in [&unsent, &sending, &waiting, &claimed, &let_out] {
        assert!(connect.is_withdrawn() && connect.is_disconnected(), "{connect:?}");
    }
    assert_eq!(unsent.let_out(), Err(Withdrawn));
    assert_eq!(sending.let_out(), Err(Withdrawn));
    let found = crate::handover::take(permission.path()).unwrap();
    assert!(matches!(found, TakeOutcome::NotThere), "{found:?}");
    assert_eq!(lockdown.let_out(), Ok(()), "it is no Connect");
}

/// The end of that send is recorded first. Recorded later, it would undo what the next one has shown.
#[skuld::test]
fn what_comes_after_a_request_taken_back_in_its_send_waits_for_the_end_of_the_send() {
    let asks = Asks::default();
    let mut on = asks.ask(Ask::LockdownOn);
    on.sending().unwrap();
    drop(asks.ask_unblock());
    let off = asks.ask(Ask::LockdownOff);
    assert!(on.is_withdrawn());
    assert!(Task::spawn(off.earlier_over()).poll().is_pending());

    drop(on);

    assert!(Task::spawn(off.earlier_over()).poll().is_ready());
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
    let shown = || cell.snapshot().own_change();
    assert_eq!(shown(), None);

    let mut connect = asks.ask(Ask::Connect);
    assert_eq!(shown(), Some(Connecting), "clicked");
    connect.let_out().unwrap();
    assert_eq!(shown(), Some(Connecting), "sent");
    drop(asks.ask_unblock());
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
    let unsent = asks.ask(Ask::Connect);
    drop(asks.ask_unblock());
    assert_eq!(shown(), None, "taken back before it was sent");
    drop(unsent);
}

/// Whether the bridge may have a Connect of this app, which brings the block of Lockdown.
#[skuld::test]
fn a_connect_is_out_from_when_it_leaves_the_app_until_a_disconnect_is_carried_out() {
    let cell = ProxyStateCell::new();
    let asks = Asks::shown_in(cell.clone());
    let shown = || cell.snapshot().own;

    let helped = asks.ask(Ask::Connect);
    assert_eq!(shown(), Some(OwnRequest::ConnectNotOut), "clicked");
    let handover = Arc::new(Handover::write(&helped.request()).unwrap());
    helped.ticket().hand_over(handover).unwrap();
    assert_eq!(shown(), Some(OwnRequest::Connect), "the helper may send it at any time");
    drop(helped);

    let mut connect = asks.ask(Ask::Connect);
    connect.let_out().unwrap();
    assert_eq!(shown(), Some(OwnRequest::Connect), "sent");
    let disconnect = sent(asks.ask_disconnect());
    assert_eq!(shown(), Some(OwnRequest::DisconnectOverConnect));
    let later = asks.ask(Ask::Connect);
    assert_eq!(shown(), Some(OwnRequest::Connect), "the first one is still out");
    drop(later);

    asks.commit(None, |registry, _| registry.disconnect_carried_out());
    assert_eq!(shown(), Some(OwnRequest::Disconnect));
    disconnect.end(&Ok(ToggleOutcome::Stopped));
    assert_eq!(shown(), None, "its answer is still to come");
}

/// Each way a Connect or a Disconnect can end, its task lost among them: what every dashboard shows from then on.
#[skuld::test]
fn a_request_that_ended_without_success_is_shown_as_failed() {
    use ConnectionState::{Connected, Stopped};
    type Ends = fn(&Asks);
    let rows: [(&str, ConnectionState, Ends, ShownConnection); 10] = [
        (
            "a connect that nobody settled",
            Stopped,
            |asks| drop(asks.ask(Ask::Connect)),
            ShownConnection::ConnectFailed,
        ),
        (
            "a connect whose answer was lost",
            Stopped,
            |asks| asks.ask(Ask::Connect).let_out().unwrap(),
            ShownConnection::ConnectFailed,
        ),
        (
            "a connect that succeeded",
            Stopped,
            |asks| asks.ask(Ask::Connect).settle(),
            ShownConnection::Stopped,
        ),
        (
            "a connect taken back by an unblock",
            Stopped,
            |asks| {
                let connect = asks.ask(Ask::Connect);
                drop(asks.ask_unblock());
                drop(connect);
            },
            ShownConnection::Stopped,
        ),
        (
            "a connect taken back by a disconnect",
            Stopped,
            |asks| {
                let mut connect = asks.ask(Ask::Connect);
                connect.let_out().unwrap();
                sent(asks.ask_disconnect()).end(&Ok(ToggleOutcome::Stopped));
                drop(connect);
            },
            ShownConnection::Stopped,
        ),
        (
            "a disconnect whose task is lost",
            Connected,
            |asks| drop(sent(asks.ask_disconnect())),
            ShownConnection::DisconnectFailed,
        ),
        (
            "a disconnect that failed",
            Connected,
            |asks| sent(asks.ask_disconnect()).end(&Err("no".to_owned())),
            ShownConnection::DisconnectFailed,
        ),
        (
            "a disconnect that had nothing to end at the bridge",
            Connected,
            |asks| sent(asks.ask_disconnect()).end(&Ok(ToggleOutcome::Cancelled)),
            ShownConnection::Connected,
        ),
        (
            "an update that was not installed",
            Stopped,
            |asks| drop(asks.ask_update()),
            ShownConnection::Stopped,
        ),
        (
            "a lockdown that was not turned on",
            Stopped,
            |asks| drop(asks.ask(Ask::LockdownOn)),
            ShownConnection::Stopped,
        ),
    ];
    for (case, bridge, ends, expected) in rows {
        let cell = ProxyStateCell::new();
        cell.commit(bridge);
        ends(&Asks::shown_in(cell.clone()));
        assert_eq!(cell.snapshot().connection(), expected, "{case}");
    }
}

/// No dashboard draws "Disconnected" between "Connecting..." and "Connection failed": whoever watches sees one change.
#[skuld::test]
fn a_failure_is_shown_in_one_step_with_the_end_of_its_request() {
    type Asked = fn(&Asks) -> Box<dyn std::any::Any>;
    let connect: Asked = |asks| Box::new(asks.ask(Ask::Connect));
    let disconnect: Asked = |asks| Box::new(asks.ask_disconnect());
    for (bridge, ask) in [
        (ConnectionState::Stopped, connect),
        (ConnectionState::Connected, disconnect),
    ] {
        let cell = ProxyStateCell::new();
        cell.commit(bridge);
        let asked = ask(&Asks::shown_in(cell.clone()));
        let under_way = cell.snapshot().seq;

        drop(asked);

        assert_eq!(cell.snapshot().seq, under_way + 1, "{bridge:?}");
    }
}
