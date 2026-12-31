use super::*;

fn id(id: &str) -> AttemptId {
    id.parse().unwrap()
}

/// What the person asked for, under this id.
pub(crate) fn ask_as(asks: &Asks, ask: Ask, attempt: &str) -> Asked {
    asks.ask_with_id(ask, id(attempt))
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

/// Each way a dashboard's click is taken back before its `start_proxy` comes.
#[skuld::test]
fn a_dashboard_click_that_was_taken_back_is_not_claimed() {
    type TakeBack = fn(&Asks);
    let ways: [(&str, TakeBack); 3] = [
        ("an Unblock", |asks| drop(asks.ask_unblock())),
        ("a Cancel", |asks| {
            assert_eq!(asks.cancel(&id("a")), CancelOutcome::Done)
        }),
        ("its page is gone", |asks| asks.end_unclaimed("dashboard-1")),
    ];
    for (way, take_back) in ways {
        let asks = Asks::default();
        asks.ask_in_window(id("a"), "dashboard-1");

        take_back(&asks);

        assert!(asks.claim(&id("a")).is_none(), "{way}");
        assert!(names(&asks).is_empty(), "{way}");
    }
}

/// The page of a Connect that is under way closes: the Connect goes on, as one from the tray does.
#[skuld::test]
fn a_page_that_goes_ends_only_its_own_unclaimed_clicks() {
    let asks = Asks::default();
    asks.ask_in_window(id("other"), "dashboard-2");
    asks.ask_in_window(id("claimed"), "dashboard-1");
    let claimed = asks.claim(&id("claimed")).unwrap();

    asks.end_unclaimed("dashboard-1");

    assert!(!claimed.is_withdrawn());
    assert!(asks.claim(&id("other")).is_some());
}

/// The wait is for the Unblocks before the click, not for those before the `start_proxy` that follows it.
#[skuld::test]
fn a_dashboard_click_waits_for_the_unblocks_open_when_it_was_made() {
    let asks = Asks::default();
    let ended = asks.ask_unblock();
    drop(ended);
    let open = asks.ask_unblock();
    asks.ask_in_window(id("a"), "dashboard-1");

    let asked = asks.claim(&id("a")).unwrap();

    assert_eq!(asked.earlier.len(), 1);
    assert!(!asked.earlier[0].is_cancelled());
    drop(open);
    assert!(asked.earlier[0].is_cancelled());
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
                asked.came_back(false);
            },
            false,
        ),
        (
            "its answer was lost",
            |asked| {
                asked.let_out().unwrap();
                asked.came_back(true);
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
    assert!(after.earlier.is_empty());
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

#[skuld::test]
fn a_cancel_withdraws_only_the_request_it_names() {
    let asks = Asks::default();
    let mut unsent = ask_as(&asks, Ask::Connect, "unsent");
    let mut sent = ask_as(&asks, Ask::Connect, "sent");
    sent.let_out().unwrap();
    let mut other = ask_as(&asks, Ask::Connect, "other");

    assert_eq!(asks.cancel(&id("unsent")), CancelOutcome::Done);
    assert_eq!(asks.cancel(&id("sent")), CancelOutcome::TellBridge);
    assert_eq!(asks.cancel(&id("never-asked-for")), CancelOutcome::Done);

    assert_eq!(unsent.let_out(), Err(Withdrawn));
    assert!(sent.is_withdrawn());
    assert_eq!(other.let_out(), Ok(()));
}
