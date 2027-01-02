//! Every ordered pair of whole operations over the two pf cover records, from every entry state of the records.
//!
//! The cover lock makes two operations a sequence, so a cell is one order of two complete operations (a transient
//! engage, `release_all`, `disengage_lockdown`), not an interleaving of their steps. The records are real files and
//! every record step is the production one (`pf_record`); only pf is modelled: which tokens it holds, which ruleset is
//! loaded, and whether `pfctl -X` works. The entry states are the ones a past run can leave behind ([`Entry`]). When
//! `-X` fails, or a restore (`reload_default`, `load_ruleset` of a snapshot) fails, it fails for the first operation
//! only: a failed drop or restore is the case the order matters for.
//!
//! The standing engage is not a party. It shares `drop_displaced` and `pf_record` with the transient engage, which is a
//! party, so an order "standing engage, then X" differs only in which record type it writes and which `pfctl` calls it
//! makes; the first is covered by `persist_baseline` in `macos_settle_tests`, the second by the privileged macOS lanes.
//!
//! After a cell, for any order:
//!
//! - a token pf holds is dropped at most once, and one it never held is asked for at most once;
//! - no `pfctl -X` while a record names that token: a crash between the drop and the write that follows would leave a
//!   record for a token pf may hand to another app;
//! - every record names a token pf held, and every token pf holds is named by a record, but for the anonymous one an
//!   unusable file never named and the ones whose drop failed (a release clears its record whatever the drop did, an
//!   engage's displaced-token drop is best-effort; both are warned);
//! - a blocked host has a record to recover it from;
//! - a release or disengage leaves no readable record behind, and returns `Ok` only over none at all, except over a
//!   failed restore: the cover is still in force, so it returns `Err` and clears nothing (record and token stay);
//! - a failed drop is never a release's error: a release or disengage returns `Err` only over a record it could not
//!   read.

use std::collections::BTreeSet;
use std::path::Path;

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rules {
    Open,
    Transient,
    Standing,
}

/// What pf holds, and the failures it can be told to raise.
struct Pf {
    rules: Rules,
    live: BTreeSet<String>,
    /// Tokens no record names: held for a record that is gone, an unusable file with no token, or one that cannot be
    /// read.
    anonymous: BTreeSet<String>,
    /// Tokens whose `-X` failed while pf held them, so nothing drops them again.
    left_by_a_failed_drop: BTreeSet<String>,
    /// Tokens a record named at the start that pf never held; each may be asked for once.
    stale: BTreeSet<String>,
    started_stale: BTreeSet<String>,
    double_drops: Vec<String>,
    /// Tokens `-X` was asked for while a record still named them.
    dropped_while_named: Vec<String>,
    minted: u32,
    drops_fail: bool,
    restores_fail: bool,
    /// Restores that were asked for and failed, so a party that hit one can be told apart from one that did not.
    failed_restores: u32,
}

impl Pf {
    fn enable(&mut self) -> String {
        self.minted += 1;
        let token = format!("new{}", self.minted);
        self.live.insert(token.clone());
        token
    }

    /// A restore of the host's rules: on failure the rules stay as they were.
    fn restore(&mut self) -> Result<(), RoutingError> {
        if self.restores_fail {
            self.failed_restores += 1;
            return Err(RoutingError::RouteSetup("mock restore failure".into()));
        }
        self.rules = Rules::Open;
        Ok(())
    }

    fn drop_token(&mut self, token: &str) -> Result<(), RoutingError> {
        if !self.live.contains(token) {
            if !self.stale.remove(token) {
                self.double_drops.push(token.to_owned());
            }
            return Err(RoutingError::RouteSetup("mock pfctl -X: unknown token".into()));
        }
        if self.drops_fail {
            self.left_by_a_failed_drop.insert(token.to_owned());
            return Err(RoutingError::RouteSetup("mock pfctl -X failure".into()));
        }
        self.live.remove(token);
        Ok(())
    }
}

/// The real records at `dir` and a modelled pf: the production sequencers run over this.
struct Host<'a> {
    lock: &'a CoverLock,
    pf: &'a mut Pf,
}

impl Host<'_> {
    /// What `pfctl -s labels` would answer.
    fn label(&self) -> LabelAnswer {
        match self.pf.rules {
            Rules::Standing => LabelAnswer::Loaded,
            Rules::Open | Rules::Transient => LabelAnswer::NotLoaded,
        }
    }

    /// `pfctl -X`, noting a record that still names the token.
    fn drop_checked(&mut self, token: &str) -> Result<(), RoutingError> {
        let transient = pf_record::read::<state::FailClosedState>(self.lock.state_dir());
        let standing = pf_record::read::<lockdown_state::LockdownPfState>(self.lock.state_dir());
        if transient.pf_token() == Some(token) || standing.pf_token() == Some(token) {
            self.pf.dropped_while_named.push(token.to_owned());
        }
        self.pf.drop_token(token)
    }
}

impl CoverRulesetOps for Host<'_> {
    fn load_ruleset(&mut self, _text: &str) -> Result<(), RoutingError> {
        self.pf.rules = Rules::Transient;
        Ok(())
    }

    fn flush_states(&mut self) -> Result<(), RoutingError> {
        Ok(())
    }

    fn drop_token(&mut self, token: &str) -> Result<(), RoutingError> {
        self.drop_checked(token)
    }
}

impl EngageOps for Host<'_> {
    fn pf_enabled(&mut self) -> Result<bool, RoutingError> {
        Ok(!self.pf.live.is_empty())
    }

    fn enable_capture_token(&mut self) -> Result<String, RoutingError> {
        Ok(self.pf.enable())
    }

    fn save_transient(&mut self, st: &state::FailClosedState) -> Result<Option<String>, RoutingError> {
        pf_record::swap(self.lock, st, None)
            .map_err(|e| RoutingError::state_op_failed(StateOp::Write, "failclosed-state", &e))
    }

    fn transient_restore(&mut self, token: &str) {
        let _ = release_transient(Ok(Some(token)), false, self);
    }

    fn rules_in_force(&mut self) -> Result<RulesInForce, RoutingError> {
        unreachable!("only a standing engage asks, and it is not a party")
    }

    fn standing_restore(&mut self) {
        unreachable!("only a standing engage asks, and it is not a party")
    }
}

impl PfOps for Host<'_> {
    fn reload_default(&mut self) -> Result<(), RoutingError> {
        self.pf.restore()
    }

    fn load_ruleset(&mut self, _text: &str) -> Result<(), RoutingError> {
        self.pf.restore()
    }

    fn drop_token(&mut self, token: &str) -> Result<(), RoutingError> {
        self.drop_checked(token)
    }

    fn clear_transient(&mut self, token: Option<&str>) -> Result<Cleared, RoutingError> {
        RealPfOps { lock: self.lock }.clear_transient(token)
    }

    fn clear_standing(&mut self, token: Option<&str>) -> Result<Cleared, RoutingError> {
        RealPfOps { lock: self.lock }.clear_standing(token)
    }
}

#[derive(Clone, Copy, Debug)]
enum Party {
    Engage,
    Release,
    Disengage,
}

impl Party {
    const ALL: [Party; 3] = [Party::Engage, Party::Release, Party::Disengage];

    fn run(self, host: &mut Host<'_>) -> Result<(), RoutingError> {
        let dir = host.lock.state_dir();
        match self {
            Party::Engage => engage_with(v4(), None, host).map(|_| ()),
            Party::Release => {
                let transient = pf_record::read::<state::FailClosedState>(dir);
                let standing = pf_record::read::<lockdown_state::LockdownPfState>(dir);
                let evidence = fold_presence(host.label(), standing);
                release_all_with(transient, evidence, host).into_result().map(|_| ())
            }
            Party::Disengage => {
                let file = pf_record::read::<lockdown_state::LockdownPfState>(dir);
                let evidence = fold_presence(host.label(), file);
                disengage_lockdown_with(evidence, host)
            }
        }
    }
}

/// How a record is found before the pair runs.
#[derive(Clone, Copy, Debug)]
enum Entry {
    Absent,
    /// pf blocks and holds a token, and the record that named it is gone (the state directory was wiped).
    Lost,
    Live,
    UnusableWithToken,
    UnusableWithoutToken,
    Unreadable,
    /// A live record whose token pf does not hold (a reboot, or a drop the record never saw): `-X` of it fails whatever
    /// else is true.
    Stale,
}

impl Entry {
    const TRANSIENT: [Entry; 6] = [
        Entry::Absent,
        Entry::Live,
        Entry::UnusableWithToken,
        Entry::UnusableWithoutToken,
        Entry::Unreadable,
        Entry::Stale,
    ];

    /// `Lost` is the standing cover's alone: only its ruleset carries a label pf can be asked for.
    const STANDING: [Entry; 7] = [
        Entry::Absent,
        Entry::Lost,
        Entry::Live,
        Entry::UnusableWithToken,
        Entry::UnusableWithoutToken,
        Entry::Unreadable,
        Entry::Stale,
    ];

    /// Writes the record `file` in `dir` this way and sets pf to hold what that record's past run left it holding.
    /// Returns whether pf blocks for it.
    fn seed(self, dir: &Path, file: &str, live_record: &str, token: &str, pf: &mut Pf) -> bool {
        let path = dir.join(file);
        let anonymous = format!("anonymous-{token}");
        match self {
            Entry::Absent => return false,
            Entry::Lost => {
                pf.live.insert(anonymous.clone());
                pf.anonymous.insert(anonymous);
            }
            Entry::Live => {
                std::fs::write(&path, live_record).unwrap();
                pf.live.insert(token.to_owned());
            }
            Entry::UnusableWithToken => {
                std::fs::write(&path, live_record.replace("\"version\":1", "\"version\":2")).unwrap();
                pf.live.insert(token.to_owned());
            }
            Entry::UnusableWithoutToken => {
                std::fs::write(&path, b"{not json").unwrap();
                pf.live.insert(anonymous.clone());
                pf.anonymous.insert(anonymous);
            }
            Entry::Unreadable => {
                std::fs::create_dir(&path).unwrap();
                pf.live.insert(anonymous.clone());
                pf.anonymous.insert(anonymous);
            }
            Entry::Stale => {
                std::fs::write(&path, live_record).unwrap();
                pf.stale.insert(token.to_owned());
                pf.started_stale.insert(token.to_owned());
                return false;
            }
        }
        true
    }
}

const TRANSIENT_LIVE: &str = r#"{"version":1,"pf_token":"t-old","pf_was_enabled":false}"#;
const STANDING_LIVE: &str =
    r#"{"version":1,"pf_token":"s-old","main_snapshot":"","nat_snapshot":"","main_snapshot_captured":true}"#;

/// Runs one cell and returns what it broke.
fn violations_of(first: Party, second: Party, transient: Entry, standing: Entry, fault: Fault) -> Vec<String> {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let lock = CoverLock::acquire(dir);
    let mut pf = Pf {
        rules: Rules::Open,
        live: BTreeSet::new(),
        anonymous: BTreeSet::new(),
        left_by_a_failed_drop: BTreeSet::new(),
        stale: BTreeSet::new(),
        started_stale: BTreeSet::new(),
        double_drops: Vec::new(),
        dropped_while_named: Vec::new(),
        minted: 0,
        drops_fail: false,
        restores_fail: false,
        failed_restores: 0,
    };
    for (entry, file, live_record, token) in [
        (transient, state::STATE_FILE_NAME, TRANSIENT_LIVE, "t-old"),
        (standing, lockdown_state::STATE_FILE_NAME, STANDING_LIVE, "s-old"),
    ] {
        if entry.seed(dir, file, live_record, token, &mut pf) {
            pf.rules = match file == lockdown_state::STATE_FILE_NAME {
                true => Rules::Standing,
                false if pf.rules == Rules::Open => Rules::Transient,
                false => pf.rules,
            };
        }
    }

    let mut found = Vec::new();
    for (index, party) in [first, second].into_iter().enumerate() {
        pf.drops_fail = fault == Fault::DropsFail && index == 0;
        pf.restores_fail = fault == Fault::RestoresFail && index == 0;
        let covered: &[&str] = match party {
            Party::Engage => &[],
            Party::Release => &[state::STATE_FILE_NAME, lockdown_state::STATE_FILE_NAME],
            Party::Disengage => &[lockdown_state::STATE_FILE_NAME],
        };
        let existed: Vec<bool> = covered.iter().map(|file| dir.join(file).exists()).collect();
        let failed_restores = pf.failed_restores;
        let result = party.run(&mut Host {
            lock: &lock,
            pf: &mut pf,
        });
        pf.drops_fail = false;
        pf.restores_fail = false;
        if pf.failed_restores > failed_restores {
            // The cover is still in force: the party says so, and clears nothing.
            if result.is_ok() {
                found.push(format!("{party:?} returned Ok over a failed restore"));
            }
            let kept: Vec<bool> = covered.iter().map(|file| dir.join(file).exists()).collect();
            if kept != existed {
                found.push(format!("{party:?} cleared a record over a failed restore"));
            }
            continue;
        }
        // A release restores before it clears: what it leaves is a record it could not read (a directory), and
        // then only with an error.
        let left: Vec<&&str> = covered
            .iter()
            .filter(|file| dir.join(file).is_file() || (result.is_ok() && dir.join(file).exists()))
            .collect();
        if !left.is_empty() {
            found.push(format!("{party:?} returned {result:?} and left {left:?}"));
        }
        let unread = covered
            .iter()
            .any(|file| dir.join(file).exists() && !dir.join(file).is_file());
        if result.is_err() && !covered.is_empty() && !unread {
            found.push(format!("{party:?} returned {result:?} with every record readable"));
        }
    }

    found.extend(
        pf.double_drops
            .iter()
            .map(|t| format!("pf was asked to drop {t} twice")),
    );
    found.extend(
        pf.dropped_while_named
            .iter()
            .map(|t| format!("pfctl -X {t} ran while a record still named it")),
    );
    let transient_named = pf_record::read::<state::FailClosedState>(dir);
    let standing_named = pf_record::read::<lockdown_state::LockdownPfState>(dir);
    let named: Vec<&str> = [transient_named.pf_token(), standing_named.pf_token()]
        .into_iter()
        .flatten()
        .collect();
    for token in &named {
        if !pf.live.contains(*token) && !pf.started_stale.contains(*token) {
            found.push(format!("a record names {token}, which pf no longer holds"));
        }
    }
    for token in &pf.live {
        if !named.contains(&token.as_str())
            && !pf.anonymous.contains(token)
            && !pf.left_by_a_failed_drop.contains(token)
        {
            found.push(format!("pf holds {token} and no record names it"));
        }
    }
    let any_record = [state::STATE_FILE_NAME, lockdown_state::STATE_FILE_NAME]
        .into_iter()
        .any(|f| dir.join(f).exists());
    if pf.rules != Rules::Open && !any_record {
        found.push(format!("pf blocks ({:?}) and no record could recover it", pf.rules));
    }
    found
}

/// What fails during the first operation of a cell, if anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    None,
    DropsFail,
    RestoresFail,
}

fn every_cell(fault: Fault) {
    let mut red = Vec::new();
    let mut cells = 0;
    for first in Party::ALL {
        for second in Party::ALL {
            for transient in Entry::TRANSIENT {
                for standing in Entry::STANDING {
                    cells += 1;
                    let found = violations_of(first, second, transient, standing, fault);
                    if !found.is_empty() {
                        red.push(format!(
                            "{first:?} then {second:?} | transient {transient:?}, standing {standing:?}\n    {}",
                            found.join("\n    ")
                        ));
                    }
                }
            }
        }
    }
    assert!(
        red.is_empty(),
        "{} of {cells} cells are red:\n{}",
        red.len(),
        red.join("\n")
    );
}

#[skuld::test]
fn no_order_of_two_cover_operations_breaks_a_record_invariant() {
    every_cell(Fault::None);
}

#[skuld::test]
fn no_order_of_two_cover_operations_breaks_a_record_invariant_after_a_failed_token_drop() {
    every_cell(Fault::DropsFail);
}

#[skuld::test]
fn no_order_of_two_cover_operations_breaks_a_record_invariant_after_a_failed_restore() {
    every_cell(Fault::RestoresFail);
}
