use super::*;

/// For what the run knows and what is recorded: whether Lockdown reads as on, and whether a connection blocks.
#[skuld::test]
fn what_the_run_knows_and_the_record_decide_together() {
    use KnownLockdown::*;
    let cases = [
        (ByRecord, Intent::On, (true, true)),
        (ByRecord, Intent::Off, (false, false)),
        (ByRecord, Intent::Unset, (false, false)),
        (ByRecord, Intent::Unreadable, (true, false)),
        (FoundOn, Intent::On, (true, true)),
        (FoundOn, Intent::Off, (false, false)),
        (FoundOn, Intent::Unset, (true, true)),
        (FoundOn, Intent::Unreadable, (true, true)),
        (TurnedOff, Intent::On, (false, false)),
        (TurnedOff, Intent::Off, (false, false)),
        (TurnedOff, Intent::Unset, (false, false)),
        (TurnedOff, Intent::Unreadable, (false, false)),
    ];
    let mut wrong = Vec::new();
    for (known, recorded, expected) in cases {
        let intent = known.over(recorded);
        let got = (intent.reads_armed(), intent.installs_standing_cover());
        if got != expected {
            wrong.push(format!(
                "{known:?} over {recorded:?}: expected {expected:?}, got {got:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
