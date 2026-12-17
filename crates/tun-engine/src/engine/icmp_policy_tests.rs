//! Tripwire: per-variant ICMP policy lives on its type (docs/contributing/architecture/kill-switch.md#the-decisions).
//!
//! The type and code a refusal or a router's error is sent as, a query's reply type, and the packet an answer is
//! written back as are each decided by one exhaustive match in `icmp.rs`; whether a pinger failure is its shutdown, by
//! one in `helpers/pinger.rs`; whether a query counts against the in-flight limit, by one in `router.rs`; whether a query must leave unfragmented, by one in `fragment.rs`. A call site
//! matching a variant itself would decide again, and a variant added later would silently fall into whatever group
//! that site chose.
//!
//! The scan and what it cannot see are described in `crate::variant_scan_test_support` and `stale_key_policy_tests`.

use std::path::Path;

use crate::variant_scan_test_support::{decision_sites, production_sources};

const TYPES: [&str; 7] = [
    "QueryKind",
    "Refusal",
    "RemoteError",
    "IcmpAnswer",
    "PingerError",
    "IcmpRoute",
    "Arrival",
];

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).expect("read a walked source file")
}

#[skuld::test]
fn icmp_policy_lives_on_the_type_not_at_call_sites() {
    let sources = production_sources();
    let driver = sources
        .iter()
        .find(|p| p.ends_with("engine/driver.rs"))
        .expect("the scan found no engine/driver.rs; a tripwire that reads nothing passes forever");
    // Somebody outside the types must still ask them, or this guard has nothing to be the alternative to.
    assert!(
        read(driver).contains(".into_packet("),
        "the driver no longer asks `IcmpAnswer::into_packet` for the packet an answer is written back as"
    );

    let mut offenders = Vec::new();
    for ty in TYPES {
        let head = format!("impl {ty} {{");
        let mut defined = 0usize;
        for path in &sources {
            let text = read(path);
            defined += usize::from(text.contains(&head));
            offenders.extend(
                decision_sites(&text, ty)
                    .into_iter()
                    .map(|site| format!("{}:{site}", path.display())),
            );
        }
        assert_eq!(defined, 1, "exactly one source may define `impl {ty}`");
    }
    assert!(
        offenders.is_empty(),
        "ICMP policy decided outside its type's own `impl`:\n  {}\n\
         Add a method to the type (one exhaustive match, in one place) and ask it here instead.",
        offenders.join("\n  ")
    );
}
