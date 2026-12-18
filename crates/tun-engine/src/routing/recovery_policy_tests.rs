//! Tripwire: what recovery does with a recorded route is decided on its types
//! (docs/contributing/architecture/kill-switch.md#the-decisions).
//!
//! `RouteId::recovery` and `TunDescriptor::split_recovery` choose a `RouteRecovery`; `RouteRecovery`'s own methods say
//! what follows from it. A call site matching a variant itself would decide again.
//!
//! The scan and what it cannot see are described in `crate::variant_scan_test_support` and `stale_key_policy_tests`.

use crate::variant_scan_test_support::{decision_sites, item_span, production_sources};

/// Each type, and the items besides its own `impl` that name its variants: the ones that choose a value of it. To the
/// scan a returned value looks like a decision.
const TYPES: [(&str, &[&str]); 2] = [
    ("TunDescriptor", &["fn close_on_exec("]),
    ("RouteRecovery", &["impl RouteId {", "impl TunDescriptor {"]),
];

/// `src` with every item at `head` blanked (one per platform, for some), its line count kept.
fn without_items(mut src: String, head: &str) -> String {
    while let Some(span) = item_span(&src, head) {
        let lines = src[span.clone()].matches('\n').count();
        src.replace_range(span, &"\n".repeat(lines));
    }
    src
}

#[skuld::test]
fn recovery_policy_lives_on_the_types_not_at_call_sites() {
    let sources: Vec<_> = production_sources()
        .into_iter()
        .map(|path| {
            let text = std::fs::read_to_string(&path).expect("read a walked source file");
            (path, text)
        })
        .collect();
    let (_, state) = sources
        .iter()
        .find(|(path, _)| path.ends_with("routing/state.rs"))
        .expect("the scan found no routing/state.rs; a tripwire that reads nothing passes forever");
    // The call sites must still ask the types, or the scan guards nothing.
    for question in [".recovery(", ".stays_recorded()"] {
        assert!(state.contains(question), "routing/state.rs no longer asks `{question}`");
    }

    let mut offenders = Vec::new();
    for (ty, choosers) in TYPES {
        for head in std::iter::once(format!("impl {ty} {{")).chain(choosers.iter().map(|h| h.to_string())) {
            let defined = sources.iter().filter(|(_, text)| text.contains(&head)).count();
            assert_eq!(defined, 1, "exactly one source may define `{head}`");
        }
        for (path, text) in &sources {
            let text = choosers
                .iter()
                .fold(text.clone(), |text, head| without_items(text, head));
            offenders.extend(
                decision_sites(&text, ty)
                    .into_iter()
                    .map(|site| format!("{}:{site}", path.display())),
            );
        }
    }
    assert!(
        offenders.is_empty(),
        "recovery policy decided outside its types' own `impl`s:\n  {}\n\
         Add a method to the type (one exhaustive match, in one place) and ask it here instead.",
        offenders.join("\n  ")
    );
}
