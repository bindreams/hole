//! What a standing engage leaves when pf refuses its ruleset, from every state it can begin in. The record is a real file;
//! pf is [`RecordingEngageOps`].

use super::*;

const HOST_RULES: &str = "pass all flags any keep state\n";
const COVER_RULES: &str = "block drop out quick all label \"hole-lockdown\"\n";

/// `bridge-lockdown-pf.json` as the engage finds it.
#[derive(Debug, Clone, Copy)]
enum Found {
    Nothing,
    Record,
    /// One that this release cannot read, which still names its token.
    UnusableRecord,
}

/// Whose record is there after the failed engage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Left {
    /// As it was found, and its token not dropped.
    TheSame,
    /// It names the token that this engage holds.
    ANewOne,
}

const OLD_TOKEN: &str = "222";
const NEW_TOKEN: &str = "333";

impl Found {
    fn write(self, lock: &CoverLock) {
        match self {
            Found::Nothing => {}
            Found::Record => {
                pf_record::swap(lock, &standing_state(), None).unwrap();
            }
            Found::UnusableRecord => {
                let path = lock.state_dir().join(lockdown_state::STATE_FILE_NAME);
                std::fs::write(path, format!(r#"{{"version":99,"pf_token":"{OLD_TOKEN}"}}"#)).unwrap();
            }
        }
    }
}

#[skuld::test]
fn a_standing_engage_that_pf_refuses_undoes_only_what_began_from_no_cover() {
    use Found::{Nothing, Record, UnusableRecord};
    // The record, whether pf is enabled, the rules it lists, whether the engage is undone, and the record before that.
    let rows = [
        // A cover is in force.
        (Record, true, COVER_RULES, false, Left::TheSame),
        (Nothing, true, COVER_RULES, false, Left::ANewOne),
        (UnusableRecord, true, COVER_RULES, false, Left::ANewOne),
        // Another program has replaced the rules of one. This engage has changed nothing.
        (Record, true, HOST_RULES, false, Left::TheSame),
        // None is.
        (Nothing, true, HOST_RULES, true, Left::ANewOne),
        (Nothing, false, HOST_RULES, true, Left::ANewOne),
        (UnusableRecord, true, HOST_RULES, true, Left::ANewOne),
        (Record, false, HOST_RULES, true, Left::ANewOne),
        // Nor here: a pf that is disabled enforces none of its rules.
        (Record, false, COVER_RULES, true, Left::ANewOne),
        (Nothing, false, COVER_RULES, true, Left::ANewOne),
    ];
    for (found, pf_enabled, rules, undone, left) in rows {
        let case = format!("{found:?}, pf enabled: {pf_enabled}, {rules}");
        let dir = tempfile::tempdir().unwrap();
        let lock = CoverLock::acquire(dir.path());
        found.write(&lock);
        let mut ops = RecordingEngageOps {
            pf_enabled,
            token: NEW_TOKEN.into(),
            filter_in_force: rules.into(),
            fail_load_ruleset: true,
            ..Default::default()
        };

        let engaged = engage_lockdown_with(&lock, v4(), "utun7", None, None, &mut ops);

        assert!(engaged.is_err(), "{case}: {engaged:?}");
        assert_eq!(ops.log.contains(&"standing_restore"), undone, "{case}: {:?}", ops.log);
        let record = pf_record::read::<lockdown_state::LockdownPfState>(dir.path());
        let (token, dropped) = match (left, found) {
            (Left::TheSame, _) => (OLD_TOKEN, vec![]),
            (Left::ANewOne, Nothing) => (NEW_TOKEN, vec![]),
            // Nothing else names it any more.
            (Left::ANewOne, Record | UnusableRecord) => (NEW_TOKEN, vec![OLD_TOKEN.to_owned()]),
        };
        assert_eq!((record.pf_token(), ops.dropped), (Some(token), dropped), "{case}");
    }
}
