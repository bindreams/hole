use super::*;
use crate::asked::asked_tests::{ask_as, Task};
use crate::asked::{Ask, Asks};

async fn no_install(_: QuestionTurn, prompt: InstallPrompt) -> bool {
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
