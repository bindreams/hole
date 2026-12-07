//! Tripwire: per-variant [`StaleKeyPolicy`] policy lives on the type.
//!
//! The rule, that a decision keyed to an enum variant belongs in one exhaustive match on that type
//! (docs/contributing/architecture/kill-switch.md#the-decisions), is test-enforced for `SessionEvent` and
//! `CoverPresence` (`crates/bridge/src/reconciler_tests.rs`) and here. A site that writes `== StaleKeyPolicy::Fail`
//! silently groups any future variant with `Degrade`, the fail-open arm, which keeps a stale filter rather than
//! aborting the engage.
//!
//! An exhaustive `match` on the type is not the hazard: a third variant is a compile error there. What this forbids is
//! deciding from one variant by comparison (`==`, `!=`, `matches!`, a lone match arm, an `if let`/`while let`/let-else,
//! `assert_eq!`/`assert_ne!`, a `PartialEq` method) outside the type's own `impl`.
//!
//! `#[cfg]`-free: `StaleKeyPolicy` is Windows-only, but this is a source scan that needs no FWPM, and a guard that runs
//! only where the hazard lives runs nowhere else.
//!
//! ## Disclosed residuals
//!
//! It is a line scan over a fixed set of deciding tokens (`crate::variant_scan_test_support`). Four classes are handled
//! explicitly, each with a fixture: a decision rustfmt wrapped (`is_bare_variant`); a comparison spelled as an
//! assertion or a `PartialEq` method (`line_decides`); a variant import or a rename of the type (`renames_the_type`);
//! and an `impl` nested in a `mod`, whose exemption is bounded by its own indentation (`item_span`).
//!
//! What it does not see:
//!
//! * Binding the variant to a local (`let fail = StaleKeyPolicy::Fail; … if policy == fail`), which is dataflow, not
//!   lexing.
//! * A comparison by a callable the token list does not name (`[StaleKeyPolicy::Fail].contains(&p)`, a helper taking
//!   two policies). The list is extended by adding to it, never by inference.
//! * A variant whose name starts in lower case: `Ty::` and a lower-case letter reads as an associated function
//!   (`QueryKind::from_type`), never a variant. Such a name trips the `non_camel_case_types` lint first.
//! * An `impl` whose body shares a line with its head: its exemption runs to the next closing brace at its indentation.
//!   rustfmt does not produce this shape.
//!
//! What stands behind these is review, and the fact that the indirection has to be written on purpose. The scan is also
//! structural: it proves where the rule lives, not what it says. That `Fail` aborts and `Degrade` warns is tested as
//! behaviour in `windows_tests` (`a_refused_pre_delete_fails_a_lockdown_engage_and_degrades_a_transient_one`), on the
//! Windows lane only.

use std::path::PathBuf;

use crate::variant_scan_test_support::{self, item_span};

/// Lines of `src` that decide from a `StaleKeyPolicy` variant outside its `impl`.
fn decision_sites(src: &str) -> Vec<String> {
    variant_scan_test_support::decision_sites(src, "StaleKeyPolicy")
}

fn production_sources() -> Vec<PathBuf> {
    let found = variant_scan_test_support::production_sources();
    assert!(
        found.iter().any(|p| p.ends_with("routing/failclosed/windows.rs")),
        "the scan found no routing/failclosed/windows.rs; a tripwire that reads nothing passes forever"
    );
    found
}

#[skuld::test]
fn stale_key_policy_lives_on_the_type_not_at_call_sites() {
    let sources = production_sources();
    let mut offenders: Vec<String> = Vec::new();
    let mut asked = 0usize;
    let mut defined = 0usize;
    for path in &sources {
        let text = std::fs::read_to_string(path).expect("read a walked source file");
        defined += usize::from(item_span(&text, "impl StaleKeyPolicy {").is_some());
        asked += text.matches(".refuses_a_stale_key()").count();
        offenders.extend(
            decision_sites(&text)
                .into_iter()
                .map(|site| format!("{}:{site}", path.display())),
        );
    }

    // The scan's own preconditions, both of which a refactor could quietly
    // satisfy the guard by removing: the type must still have an `impl` to
    // exempt, and somebody outside it must still be ASKING. Without the second
    // a build that inlined every comparison back into a match would read as
    // clean.
    assert_eq!(defined, 1, "exactly one source may define `impl StaleKeyPolicy`");
    assert!(
        asked >= 2,
        "no production site asks `StaleKeyPolicy::refuses_a_stale_key`, so this guard has nothing \
         to be the alternative to"
    );

    assert!(
        offenders.is_empty(),
        "StaleKeyPolicy decided outside its own `impl`:\n  {}\n\
         Add a classifier method to `StaleKeyPolicy` (one exhaustive match, in one place) and ask \
         it here instead. `== StaleKeyPolicy::Fail` groups a future third variant with `Degrade` \
         — the arm that KEEPS a stale filter instead of aborting the engage.",
        offenders.join("\n  ")
    );
}

#[skuld::test]
fn the_guard_fires_on_a_call_site_and_stays_quiet_inside_the_type() {
    // Non-vacuity, asserted against the scan rather than by mutating a real source. The first block is the shape
    // `add_filter` must not take; the second is the exhaustive match that must stay legal.
    let offending = "\
fn add_filter(policy: StaleKeyPolicy) {
    debug_assert!(boot_time || policy == StaleKeyPolicy::Fail);
    if fresh && policy != StaleKeyPolicy::Degrade {
        strict()
    }
    let x = matches!(policy, StaleKeyPolicy::Fail);
    if let StaleKeyPolicy::Fail = policy {}
}
";
    assert_eq!(decision_sites(offending).len(), 4, "{:?}", decision_sites(offending));

    let sanctioned = "\
impl StaleKeyPolicy {
    fn refuses_a_stale_key(self) -> bool {
        match self {
            StaleKeyPolicy::Fail => true,
            StaleKeyPolicy::Degrade => false,
        }
    }
}
";
    assert!(decision_sites(sanctioned).is_empty());

    // Construction, naming and prose must not trip it, or every call site
    // becomes an offender and the guard gets whitelisted into uselessness.
    let benign = "\
/// Under `StaleKeyPolicy::Degrade` a duplicate add => Ok.
// See StaleKeyPolicy::Fail == the abort arm.
fn f() {
    let p = StaleKeyPolicy::Fail;
    submit(StaleKeyPolicy::Degrade);
    CoverSpec {
        stale_key: StaleKeyPolicy::Fail,
    }
}
";
    assert!(decision_sites(benign).is_empty(), "{:?}", decision_sites(benign));
}

#[skuld::test]
fn the_guard_sees_a_decision_split_across_lines_and_a_variant_import() {
    // The two evasions a line-level scan is naturally blind to, and both are
    // reachable by an ordinary edit rather than by malice: rustfmt WRAPS a
    // long `matches!` or `==`, putting the variant on its own line away from
    // the deciding token, and `use StaleKeyPolicy::Fail;` lets every later
    // comparison be written unqualified.
    let wrapped = "\
fn verdict(policy: StaleKeyPolicy) -> bool {
    matches!(
        policy,
        StaleKeyPolicy::Fail
    )
}
";
    // The `matches!(` line itself names no variant, so it is the WRAPPED one
    // that has to fire — which is the whole point: without `is_bare_variant`
    // neither line carries both halves and the scan sees nothing at all.
    assert_eq!(decision_sites(wrapped), ["4: StaleKeyPolicy::Fail"]);

    let imported = "use super::StaleKeyPolicy::Fail;\nfn f(p: X) -> bool { p == Fail }\n";
    assert_eq!(
        decision_sites(imported),
        ["1: use super::StaleKeyPolicy::Fail;"],
        "the spend is invisible, so the import is what must fire"
    );
}

#[skuld::test]
fn the_guard_reads_only_paths_to_the_types_own_variants() {
    // `Ty::` and a capital names a variant. An associated function is no decision, and a type whose name merely ends
    // in the scanned one is another type.
    let other_paths = "fn f(q: OtherStaleKeyPolicy) -> bool {
    if let Some(p) = StaleKeyPolicy::from_name(name) {}
    q == OtherStaleKeyPolicy::Fail
}
";
    assert!(
        decision_sites(other_paths).is_empty(),
        "{:?}",
        decision_sites(other_paths)
    );

    // A braced or glob import brings the variants in unqualified, as a one-variant import does.
    assert_eq!(
        decision_sites(
            "use super::StaleKeyPolicy::{Degrade, Fail};
"
        ),
        ["1: use super::StaleKeyPolicy::{Degrade, Fail};"]
    );
    assert_eq!(
        decision_sites(
            "use super::StaleKeyPolicy::*;
"
        ),
        ["1: use super::StaleKeyPolicy::*;"]
    );
}

#[skuld::test]
fn the_guard_sees_a_second_name_bound_to_the_type() {
    // Same evasion the variant import closes, one level up: rename the TYPE and
    // every later `Skp::Fail` carries neither the literal `StaleKeyPolicy::`
    // the scan filters on nor a variant path it could recognise. `use … as`
    // and `type … =` are the two ways to write it, and closing one without the
    // other is the half-closure this guard was found committing.
    let aliased_import = "use super::StaleKeyPolicy as Skp;\nfn f(p: Skp) -> bool { p == Skp::Fail }\n";
    assert_eq!(
        decision_sites(aliased_import),
        ["1: use super::StaleKeyPolicy as Skp;"],
        "the spend is unqualified, so the rename is what must fire"
    );

    let alias_item = "pub(crate) type Skp = StaleKeyPolicy;\nfn f(p: Skp) -> bool { p == Skp::Fail }\n";
    assert_eq!(
        decision_sites(alias_item),
        ["1: pub(crate) type Skp = StaleKeyPolicy;"],
        "a `type` alias renames the type exactly as `use … as` does"
    );

    // Importing the type under its OWN name is how every consumer reaches it,
    // and leaves every later decision written `StaleKeyPolicy::Fail` — visible.
    // Flagging it would whitelist the guard into uselessness, and a neighbour's
    // `as` in the same braced list must not drag it in either.
    let plain = "use super::StaleKeyPolicy;\nuse super::{StaleKeyPolicy, RoutingError as E};\n";
    assert!(decision_sites(plain).is_empty(), "{:?}", decision_sites(plain));
}

#[skuld::test]
fn the_guard_sees_a_comparison_written_as_an_assertion_or_a_method() {
    // `debug_assert!(… || policy == StaleKeyPolicy::Fail, …)` is the form `add_filter` must not take, and
    // `debug_assert_eq!` is its obvious tidy-up, a form with no `==` in it at all. The method forms are the same
    // comparison spelled through `PartialEq` instead of an operator.
    let asserted = "\
fn f(p: StaleKeyPolicy) {
    debug_assert_eq!(p, StaleKeyPolicy::Fail);
    assert_ne!(p, StaleKeyPolicy::Degrade);
}
";
    assert_eq!(decision_sites(asserted).len(), 2, "{:?}", decision_sites(asserted));

    let methods = "\
fn f(p: StaleKeyPolicy) -> bool {
    p.eq(&StaleKeyPolicy::Fail)
        || p.ne(&StaleKeyPolicy::Degrade)
        || PartialEq::eq(&p, &StaleKeyPolicy::Fail)
}
";
    assert_eq!(decision_sites(methods).len(), 3, "{:?}", decision_sites(methods));
}

#[skuld::test]
fn an_exemption_cannot_drift_past_the_impl_it_is_anchored_to() {
    // `item_span` bounds on the type's OWN column-0 closing brace. Without
    // that, an exemption anchored at the `impl` would swallow every decision
    // site below it in the file, which on `windows.rs` includes `add_filter`'s.
    let src = "\
impl StaleKeyPolicy {
    fn refuses_a_stale_key(self) -> bool {
        match self {
            StaleKeyPolicy::Fail => true,
            StaleKeyPolicy::Degrade => false,
        }
    }
}

fn later(policy: StaleKeyPolicy) -> bool {
    policy == StaleKeyPolicy::Fail
}
";
    assert_eq!(
        decision_sites(src),
        ["11: policy == StaleKeyPolicy::Fail"],
        "a site AFTER the impl must still be seen"
    );
}

#[skuld::test]
fn an_exemption_anchored_to_a_nested_impl_ends_at_that_impl() {
    // The same drift one level in. An `impl` inside a `mod` closes on an
    // INDENTED brace, so a span bounded by the first COLUMN-0 `}` runs to the
    // module's — exempting every decision site between the two. `windows.rs`
    // puts the `impl` at column 0 today, which is exactly why this has to be a
    // fixture: moving it into a submodule would silence the guard with no
    // other symptom.
    let src = "\
mod policy {
    impl StaleKeyPolicy {
        fn refuses_a_stale_key(self) -> bool {
            match self {
                StaleKeyPolicy::Fail => true,
                StaleKeyPolicy::Degrade => false,
            }
        }
    }

    fn later(policy: StaleKeyPolicy) -> bool {
        policy == StaleKeyPolicy::Fail
    }
}
";
    assert_eq!(
        decision_sites(src),
        ["12: policy == StaleKeyPolicy::Fail"],
        "the exemption must end at the nested impl's own brace, not the module's"
    );
}
