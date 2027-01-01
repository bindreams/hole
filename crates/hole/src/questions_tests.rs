use super::*;
use crate::asked::asked_tests::{ask_as, Task};
use crate::asked::{Ask, Asks};
use crate::state::state_tests::poll_once;

/// A question that is on the screen until the answer is sent.
fn on_screen() -> (std::sync::mpsc::Sender<()>, impl FnOnce() + Send + 'static) {
    let (answer, answered) = std::sync::mpsc::channel();
    (answer, move || answered.recv().unwrap())
}

async fn no_install(_: InstallOffer, prompt: InstallPrompt) -> bool {
    panic!("the person is asked to {prompt:?}")
}

/// Two requests found no service. The person has installed it at the first question.
#[skuld::test]
fn a_service_that_an_earlier_answer_put_right_is_not_offered_again() {
    let (asks, questions) = (Asks::default(), Questions::default());
    let asked = asks.ask(Ask::Connect);
    let mut first = Task::spawn(questions.turn());
    let std::task::Poll::Ready(first) = first.poll() else {
        panic!("no question is open");
    };
    let gate = std::cell::Cell::new(InstallGate::Prompt(InstallPrompt::Install));
    let mut offer = Task::spawn(questions.offer_install(asked.ticket(), || gate.get(), no_install));
    assert!(offer.poll().is_pending());

    gate.set(InstallGate::Proceed);
    drop(first);

    assert!(offer.is_woken());
    assert_eq!(offer.poll(), std::task::Poll::Ready(Ok(())));
}

/// The person is not asked about it any more, and is free to ask for it again.
#[skuld::test]
fn a_request_taken_back_while_its_question_waits_ends() {
    let (asks, questions) = (Asks::default(), Questions::default());
    let asked = ask_as(&asks, Ask::Connect, "a");
    let mut on_screen = Task::spawn(questions.turn());
    let _on_screen = on_screen.poll();
    let gate = || InstallGate::Prompt(InstallPrompt::Install);
    let mut offer = Task::spawn(questions.offer_install(asked.ticket(), gate, no_install));
    assert!(offer.poll().is_pending());

    asks.cancel(&"a".parse().unwrap());

    assert!(offer.is_woken());
    assert_eq!(offer.poll(), std::task::Poll::Ready(Err(InstallStop::Withdrawn)));
}

/// An Exit ends the request and with it the wait for the answer.
#[skuld::test]
async fn a_question_that_nobody_waits_for_keeps_the_next_one_from_opening() {
    for last in [true, false] {
        let questions = Questions::default();
        let (answer, question) = on_screen();
        let turn = questions.turn().await;
        let mut shown: std::pin::Pin<Box<dyn Future<Output = ()>>> = match last {
            true => Box::pin(async { turn.show(question).await.unwrap() }),
            false => Box::pin(async { drop(turn.show_first(question).await.unwrap()) }),
        };
        assert!(poll_once(shown.as_mut()).is_pending());
        drop(shown);
        let mut next = Box::pin(questions.turn());
        assert!(poll_once(next.as_mut()).is_pending(), "last: {last}");

        answer.send(()).unwrap();

        drop(next.await);
    }
}

/// An installation takes long, and the person is not asked for another one meanwhile.
#[skuld::test]
async fn only_the_next_offer_waits_for_an_installation() {
    let (asks, questions) = (Asks::default(), Questions::default());
    let (first, second) = (asks.ask(Ask::Connect), asks.ask(Ask::Connect));
    let gate = std::cell::Cell::new(InstallGate::Prompt(InstallPrompt::Install));
    let (runs, running) = tokio::sync::oneshot::channel();
    let (end, ended) = tokio::sync::oneshot::channel::<()>();
    let install = |offer: InstallOffer, _| async {
        let run = async |()| {
            runs.send(()).unwrap();
            ended.await.unwrap();
        };
        offer.show(|| (), run).await.is_ok()
    };
    let mut installing = Box::pin(questions.offer_install(first.ticket(), || gate.get(), install));
    tokio::select! {
        ended = installing.as_mut() => panic!("it ended by itself: {ended:?}"),
        runs = running => runs.unwrap(),
    }

    let other = poll_once(Box::pin(questions.turn()).as_mut());
    assert!(other.is_ready(), "a question waits for the installation");
    drop(other);
    let mut next = Box::pin(questions.offer_install(second.ticket(), || gate.get(), no_install));
    assert!(poll_once(next.as_mut()).is_pending());

    gate.set(InstallGate::Proceed);
    end.send(()).unwrap();

    assert_eq!(installing.await, Ok(()));
    assert_eq!(next.await, Ok(()));
}

/// Each would undo half of the other.
#[skuld::test]
async fn an_installation_and_a_removal_of_the_service_wait_for_each_other() {
    let (asks, questions) = (Asks::default(), Questions::default());
    let asked = asks.ask(Ask::Connect);
    let (runs, running) = tokio::sync::oneshot::channel();
    let (end, ended) = tokio::sync::oneshot::channel::<()>();
    let remove = async |()| {
        runs.send(()).unwrap();
        ended.await.unwrap();
    };
    let mut removing = Box::pin(questions.offer_uninstall().await.show(|| (), remove));
    tokio::select! {
        ended = removing.as_mut() => panic!("it ended by itself: {ended:?}"),
        runs = running => runs.unwrap(),
    }
    let mut next = Box::pin(questions.offer_install(asked.ticket(), || InstallGate::Proceed, no_install));
    assert!(
        poll_once(next.as_mut()).is_pending(),
        "an installation beside a removal"
    );
    end.send(()).unwrap();
    assert_eq!(removing.await, Ok(()));
    assert_eq!(next.await, Ok(()));

    let gate = || InstallGate::Prompt(InstallPrompt::Install);
    let install = |offer: InstallOffer, _| async {
        let beside = async |()| {
            let mut removal = Box::pin(questions.offer_uninstall());
            assert!(
                poll_once(removal.as_mut()).is_pending(),
                "a removal beside an installation"
            );
        };
        offer.show(|| (), beside).await.is_ok()
    };
    assert_eq!(questions.offer_install(asked.ticket(), gate, install).await, Ok(()));
}
