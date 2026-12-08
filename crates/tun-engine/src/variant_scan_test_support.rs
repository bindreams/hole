//! The source scan behind this crate's tripwires that per-variant policy lives on its type
//! (docs/contributing/architecture/kill-switch.md#the-decisions): every line of a production source that decides from
//! one of a type's variants outside the type's own `impl`.
//!
//! Shared by `stale_key_policy_tests` and `icmp_policy_tests`. The fixtures that pin what it sees and what it misses
//! live in `stale_key_policy_tests`.

use std::ops::Range;
use std::path::{Path, PathBuf};

/// Whether `line` DECIDES from a value rather than merely naming or
/// constructing one.
///
/// Copied from `reconciler_tests`' predicate rather than shared: that module
/// is in a crate this one does not depend on. `=>` and `==`/`!=` are the
/// obvious forms; the rest are the ones that silently slipped past an earlier
/// version of those guards — `matches!`, a match arm split so a bare `Variant`
/// sits alone on its own line (leading or trailing `|`), and the three binding
/// forms, which pattern-match without any of the above tokens.
///
/// The assertion and method spellings carry no operator at all:
/// `assert_eq!`/`assert_ne!` (and so the `debug_assert_*` pair that contains
/// them) and `PartialEq`'s own `eq`/`ne`, reached as a method or as a path.
/// `debug_assert!(… || policy == Ty::Variant, …)` is a decision, and
/// `debug_assert_eq!` is its obvious tidy-up.
fn line_decides(line: &str, ty: &str) -> bool {
    let t = line.trim();
    t.contains("=>")
        || t.contains("==")
        || t.contains("!=")
        || t.contains("matches!")
        || t.contains("if let")
        || t.contains("while let")
        || (t.starts_with("let ") && t.contains(" else"))
        || t.ends_with('|')
        || t.starts_with('|')
        || t.contains("assert_eq!")
        || t.contains("assert_ne!")
        || t.contains(".eq(")
        || t.contains(".ne(")
        || t.contains("::eq(")
        || t.contains("::ne(")
        || is_bare_variant(t, ty)
}

/// Whether the line binds a SECOND NAME to the type `ty` — `use … Ty as T;`
/// or `type T = Ty;`.
///
/// Flagged wherever it sits, decision token or not, for the reason the variant
/// import is: after either one, every decision can be written `T::Variant`,
/// which carries neither the literal this scan filters on nor anything else it
/// could recognise. Closing the variant import and leaving these open would
/// have been exactly the half-closure `use Ty::Variant as V;` already
/// showed is reachable.
///
/// Importing the type under its own name is not this: it leaves every later
/// decision spelled `Ty::Variant`, in full view. So the `use` form
/// matches `Ty as `, not a bare ` as ` anywhere on the line — a
/// neighbour's rename in the same braced list is not this type's.
fn renames_the_type(trimmed: &str, ty: &str) -> bool {
    if !trimmed.contains(ty) {
        return false;
    }
    if trimmed.starts_with("use ") {
        return trimmed.contains(&format!("{ty} as "));
    }
    // `pub`, `pub(crate)`, `pub(super)` — dropped so the alias is recognised by
    // its `type` keyword rather than by its visibility.
    let item = trimmed
        .strip_prefix("pub")
        .map_or(trimmed, |rest| rest.trim_start_matches(|c| c != ' ').trim_start());
    item.starts_with("type ") && item.contains('=')
}

/// Whether the line is nothing but a path to one of `ty`'s variants, optionally comma-terminated.
///
/// This is what a multi-line `matches!(policy,\n    Ty::Variant\n)` —
/// or a wrapped `==` operand — looks like once rustfmt has had it: the
/// deciding TOKEN is on a different line from the variant, so none of the
/// predicates above sees either half. Construction does not take this shape:
/// a struct field carries its name (`field: Ty::Variant,`) and an
/// argument carries its call.
fn is_bare_variant(trimmed: &str, ty: &str) -> bool {
    let t = trimmed.strip_suffix(',').unwrap_or(trimmed);
    t.strip_prefix(&format!("{ty}::"))
        .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_alphanumeric() || c == '_'))
}

/// The byte range of the item starting at `head`, bounded by the closing brace
/// at the head's OWN indentation — so an exemption cannot drift onto a
/// neighbouring item.
///
/// Bounding on a column-0 brace instead is only right while the item sits at
/// column 0. An `impl` moved inside a `mod` closes on an indented brace, and
/// the first column-0 one after it is the module's — which would exempt every
/// decision site between the two.
///
/// `None` when the file does not hold the item at all, which is the ordinary
/// answer for every source that is not the one defining the type.
pub(crate) fn item_span(src: &str, head: &str) -> Option<Range<usize>> {
    let start = src.find(head)?;
    let line_start = src[..start].rfind('\n').map_or(0, |i| i + 1);
    let indent = &src[line_start..start];
    // A `head` found mid-line is not an item declaration; fall back to column 0
    // rather than building a closing pattern out of whatever preceded it.
    let indent = if indent.chars().all(char::is_whitespace) {
        indent
    } else {
        ""
    };
    let close = format!("\n{indent}}}\n");
    let after = &src[start..];
    let len = after.find(&close).map(|i| i + close.len() - 1).unwrap_or(after.len());
    Some(start..start + len)
}

/// Lines of `src` that decide from a variant of the type `ty`, outside the
/// type's own `impl` block.
///
/// Comment lines are skipped so prose naming the variants at length is not
/// read as decisions. Crude on purpose, the way `reconciler_tests`' is: a
/// block-comment interior is a possible false ALARM, which is safe, where a
/// silently skipped decision site is not.
///
/// Offsets are tracked from `split_inclusive`, never from `lines()`, so a CRLF
/// checkout cannot shift the exempt span out from under the scan.
pub(crate) fn decision_sites(src: &str, ty: &str) -> Vec<String> {
    let exempt = item_span(src, &format!("impl {ty} {{"));
    let mut out = Vec::new();
    let mut offset = 0usize;
    for (idx, line) in src.split_inclusive('\n').enumerate() {
        let start = offset;
        offset += line.len();
        let t = line.trim_start();
        // NOT `starts_with('*')`: that also drops real code beginning with a
        // dereference, exactly a line this guard exists to catch.
        if t.starts_with("//") || t.starts_with("/*") {
            continue;
        }
        // A variant IMPORT or a RENAME of the type is flagged wherever it sits,
        // decision token or not: `use Ty::Variant;` lets every later
        // comparison be written unqualified (`policy == Variant`) and
        // `use Ty as T;` lets it be written under a name this
        // scan's literal does not contain — neither of which a line-level scan
        // can see at the spend. Same evasion `boot_time_tripwire_tests` closes
        // for its own subject by reading the `use` rather than the spend.
        let renames = renames_the_type(t, ty);
        if !renames && !names_a_variant(line, ty) {
            continue;
        }
        if !renames && !t.starts_with("use ") && !line_decides(line, ty) {
            continue;
        }
        if exempt.as_ref().is_some_and(|r| r.contains(&start)) {
            continue;
        }
        out.push(format!("{}: {}", idx + 1, line.trim()));
    }
    out
}

/// Whether `line` holds a path to one of `ty`'s variants: `Ty::` then a capital, or the `{` or `*` of an import of
/// them. Neither an associated function (`Ty::from_type`) nor another type whose name ends in `ty` is one.
fn names_a_variant(line: &str, ty: &str) -> bool {
    let path = format!("{ty}::");
    line.match_indices(&path).any(|(at, _)| {
        let after_ident = line[..at]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == '_');
        let variant = line[at + path.len()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_uppercase() || c == '{' || c == '*');
        !after_ident && variant
    })
}

/// A Rust source that ships, as opposed to one that tests it — the same
/// exclusion `boot_time_tripwire_tests` makes, and load-bearing for the same
/// reason: a guard's own test file decides from the variants in its fixtures.
fn is_production_source(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".rs") && !n.ends_with("_tests.rs"))
}

/// Every production source of this crate, sorted. A caller asserts that a file it knows holds its type is among them:
/// a tripwire that reads nothing passes forever.
pub(crate) fn production_sources() -> Vec<PathBuf> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found: Vec<PathBuf> = walkdir::WalkDir::new(&src)
        .follow_links(true)
        .into_iter()
        .map(|e| e.expect("walk the crate sources"))
        .filter(|e| e.file_type().is_file())
        .map(walkdir::DirEntry::into_path)
        .filter(|p| is_production_source(p))
        .collect();
    found.sort();
    found
}
