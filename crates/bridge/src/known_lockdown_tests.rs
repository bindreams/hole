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

/// Only an `On` or an `Off` read at the install changes what the start began with.
#[skuld::test]
fn a_start_installs_by_what_it_began_with_unless_the_record_says_otherwise() {
    use Intent::*;
    let cases = [
        // (began, now, expected)
        (On, On, On),
        (On, Off, Off),
        (On, Unset, On),
        (On, Unreadable, On),
        (Off, On, On),
        (Off, Off, Off),
        (Off, Unset, Off),
        (Off, Unreadable, Off),
        (Unset, On, On),
        (Unset, Off, Off),
        (Unset, Unset, Unset),
        (Unset, Unreadable, Unset),
        (Unreadable, On, On),
        (Unreadable, Off, Off),
        (Unreadable, Unset, Unreadable),
        (Unreadable, Unreadable, Unreadable),
    ];
    let mut wrong = Vec::new();
    for (began, now, expected) in cases {
        let got = intent_at_install(began, now);
        if got != expected {
            wrong.push(format!("{began:?}, then {now:?}: expected {expected:?}, got {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
