use std::cell::Cell;

use super::*;
use crate::Refusal;

fn forwarded() -> IcmpRoute {
    IcmpRoute::Forwarded(Box::pin(std::future::pending()))
}

#[skuld::test]
fn an_answer_given_at_once_is_written_without_a_permit() {
    let asked = Cell::new(false);
    let admission = IcmpRoute::Answered(IcmpAnswer::Refused(Refusal::CannotCarry)).admit(|| -> Option<()> {
        asked.set(true);
        None
    });
    assert!(matches!(
        admission,
        IcmpAdmission::Write(IcmpAnswer::Refused(Refusal::CannotCarry))
    ));
    assert!(!asked.get(), "an answer given at once took an in-flight permit");
}

#[skuld::test]
fn a_forwarded_query_awaits_holding_its_permit() {
    let admission = forwarded().admit(|| Some(7));
    assert!(matches!(admission, IcmpAdmission::Await { permit: 7, .. }));
}

#[skuld::test]
fn a_forwarded_query_at_the_limit_is_dropped() {
    let admission = forwarded().admit(|| None::<()>);
    assert!(matches!(admission, IcmpAdmission::Drop));
}
