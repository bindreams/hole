//! `RuleSet` — the compiled form of a `Vec<FilterRule>`. Compilation is
//! infallible: invalid rules are dropped and recorded in `dropped`, the
//! rest are kept. The bridge surfaces the dropped list via the IPC
//! status response so the GUI can highlight problem rows.

use std::sync::Arc;

use arc_swap::ArcSwap;
use hole_common::config::{FilterAction, FilterRule};
pub use hole_common::protocol::InvalidFilter;

use super::matcher::Matcher;

/// One compiled rule: matcher + action. Rules are stored in the same
/// order as the user's input so the reverse-scan in `engine::decide`
/// preserves gitignore semantics.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub matcher: Matcher,
    pub action: FilterAction,
    /// Index of this rule in the user's original `Vec<FilterRule>`. Kept so
    /// `decide` and the block log report the user's rule number even after
    /// earlier invalid rules are dropped from `rules`.
    pub original_index: usize,
}

/// A compiled ruleset, ready for the filter engine. A session holds its own as [`LiveRules`].
#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    /// Compiled rules in the user's original order.
    pub rules: Vec<CompiledRule>,
    /// Cached: true if any rule's matcher is a domain matcher. The
    /// dispatcher uses this to skip the sniffer path entirely when only
    /// IP rules exist (no point peeking if no rule would match the name).
    pub has_domain_rules: bool,
    /// Rules that failed to compile, with their original index in the
    /// user's input and a human-readable reason.
    pub dropped: Vec<InvalidFilter>,
}

impl RuleSet {
    /// Compile a slice of `FilterRule`s into a `RuleSet`. Never fails:
    /// invalid rules go into `dropped`, the rest are kept.
    pub fn from_user_rules(rules: &[FilterRule]) -> Self {
        let mut compiled = Vec::with_capacity(rules.len());
        let mut dropped = Vec::new();

        for (i, rule) in rules.iter().enumerate() {
            // Wire schema uses u32 for the index; clamp explicitly so an
            // implausibly large rule list can't silently truncate.
            let index = u32::try_from(i).unwrap_or(u32::MAX);
            match Matcher::compile(&rule.address, rule.matching) {
                Ok(matcher) => compiled.push(CompiledRule {
                    matcher,
                    action: rule.action,
                    original_index: i,
                }),
                Err(err) => dropped.push(InvalidFilter {
                    index,
                    error: err.to_string(),
                }),
            }
        }

        let has_domain_rules = compiled.iter().any(|r| r.matcher.is_domain());

        Self {
            rules: compiled,
            has_domain_rules,
            dropped,
        }
    }
}

/// The rules of one session, shared by its router and its manager. Reads are lock-free.
#[derive(Debug, Clone, Default)]
pub struct LiveRules(Arc<ArcSwap<RuleSet>>);

impl LiveRules {
    pub fn new(rules: RuleSet) -> Self {
        Self(Arc::new(ArcSwap::from_pointee(rules)))
    }

    /// Replaces the rules for every flow that opens from now on.
    pub fn swap(&self, rules: RuleSet) {
        self.0.store(Arc::new(rules));
    }

    pub fn current(&self) -> impl std::ops::Deref<Target = Arc<RuleSet>> {
        self.0.load()
    }
}

#[cfg(test)]
#[path = "rules_tests.rs"]
mod rules_tests;
