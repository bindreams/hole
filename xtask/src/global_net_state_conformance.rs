//! Guard 2: binds `.config/nextest.toml`'s `global_net_state` test-group's
//! *name-substring* membership to the `global_net_state` skuld label attached
//! at each test's own definition site.
//!
//! `.config/nextest.toml` cannot be eliminated: it gives nextest's `max-threads = 1`
//! its cross-binary serialization, and nextest's filterset DSL has no
//! `test-group(...)` predicate to derive that membership from anything else. What
//! is checkable is whether the group's own name-substring filter (`cfg.filter`) and
//! the label select the exact same tests, live, for the `hole-` lane of `job_id`,
//! and whether `max-threads` is still `1`, without which the group's purpose
//! (serializing tests that mutate global OS network state) is silently gone.
//!
//! [`group_config`] reads both axes from `.config/nextest.toml`.
//! [`job_list_template`] resolves `job_id`'s `cargo nextest run` commands into
//! the one shared `cargo nextest list` argv template, erring on any divergence
//! rather than picking one. [`narrow_filter`] scopes that template to the
//! nextest.toml name-substring filter; [`set_mismatch`] diffs the two live
//! listings. [`verify`] orchestrates all four and fails, by exact test name in
//! both directions, on any divergence.
//!
//! Guard 3 answers a different question: not whether the group's membership is
//! correct (guard 2) but whether the tests it selected on THIS run executed, so
//! a job that silently ran none of them cannot look green.
//!
//! The group is NOT a subset of any one `SKULD_LABELS` lane. Its filter selects
//! by name substring and deliberately sweeps in unprivileged cases
//! (`release_all_`, `gateway_global_net_state_`) that carry no `tun` label, so
//! they run in the `"!tun"` step while the privileged members run in the `"tun"`
//! one. A single nextest profile writes one JUnit path, each run overwriting the
//! last, so one lane's report never accounts for the whole group. ci.yaml
//! therefore runs each lane under its own nextest profile (`non-tun` / `tun`,
//! chosen by `NEXTEST_PROFILE`; an empty profile table inherits
//! `[profile.default.junit]`'s path and every override, including this group's
//! `max-threads = 1`), and [`merge_executed`] merges the two reports into the one
//! set the job executed.
//!
//! The expectation is likewise NOT re-derived here. Guard 2's step lists the
//! group's live membership before the test steps run and records it
//! ([`write_expectation`]); guard 3 reads it back ([`read_expectation`]).
//! Re-listing after the run would cost a second `cargo nextest list` (64 s to
//! 3 m 30 s measured on the windows leg) and would add a second, unverified
//! derivation of the very set guard 2 pins.
//!
//! [`junit_executed_tests`] reads nextest's JUnit report
//! (`.config/nextest.toml`'s `[profile.default.junit]`) for the tests that
//! actually ran (present, un-skipped); [`set_missing`] diffs expectation
//! against union one-directionally. [`verify_executed`] orchestrates them and
//! fails, by exact test name, on any test that was selected but never shows up
//! as executed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use roxmltree::Document;
use serde::{Deserialize, Serialize};

use crate::ci_coverage;
use crate::manifest::Manifest;
use crate::skuld_label_coverage::{run_nextest_list, to_list_command};

/// Both the nextest.toml test-group key and the skuld label name, which must be
/// identical.
const LABEL_NAME: &str = "global_net_state";

// group_config ========================================================================================================

/// The `global_net_state` group's two load-bearing axes read live from
/// `.config/nextest.toml`: the name-substring `filter` its
/// `[[profile.default.overrides]]` entry matches on, and the `max-threads`
/// value that makes the group's cross-binary serialization real.
#[derive(Debug)]
pub(crate) struct GroupConfig {
    pub filter: String,
    pub max_threads: i64,
}

/// Parse `.config/nextest.toml` and read `group_name`'s `filter` (from its
/// sole `[[profile.default.overrides]]` entry) and `max-threads` (from its
/// `[test-groups.<group_name>]` table). Errs if zero or more than one
/// matching override exists, or if the `[test-groups.<group_name>]` table or
/// its `max-threads` key is absent.
pub(crate) fn group_config(nextest_toml: &str, group_name: &str) -> Result<GroupConfig> {
    let table: toml::Table = nextest_toml.parse().context("parsing .config/nextest.toml")?;

    let overrides = table
        .get("profile")
        .and_then(|v| v.get("default"))
        .and_then(|v| v.get("overrides"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let matching: Vec<&toml::Value> = overrides
        .iter()
        .filter(|o| o.get("test-group").and_then(|v| v.as_str()) == Some(group_name))
        .collect();
    let filter = match matching.as_slice() {
        [one] => one
            .get("filter")
            .and_then(|v| v.as_str())
            .with_context(|| format!("[[profile.default.overrides]] entry for test-group {group_name:?} has no filter"))?
            .to_string(),
        [] => bail!(".config/nextest.toml has no [[profile.default.overrides]] entry with test-group = {group_name:?}"),
        many => bail!(
            ".config/nextest.toml has {} [[profile.default.overrides]] entries with test-group = {group_name:?}, expected exactly one",
            many.len()
        ),
    };

    let max_threads = table
        .get("test-groups")
        .and_then(|v| v.get(group_name))
        .with_context(|| format!(".config/nextest.toml has no [test-groups.{group_name}] table"))?
        .get("max-threads")
        .with_context(|| format!("[test-groups.{group_name}] has no max-threads key"))?
        .as_integer()
        .with_context(|| format!("[test-groups.{group_name}] max-threads is not an integer"))?;

    Ok(GroupConfig { filter, max_threads })
}

// job_list_template ===================================================================================================

/// `job_id`'s shared `cargo nextest list` argv template: every test-running
/// command `ci_run_commands_for_job` returns for the job's steps `step_prefix`
/// selects, mapped through
/// [`to_list_command`], must resolve to the SAME argv (full, `-E` included).
/// Errs on zero commands or any divergence, rather than silently picking one.
pub(crate) fn job_list_template(
    ci_yaml: &str,
    manifest: &Manifest,
    job_id: &str,
    step_prefix: Option<&str>,
) -> Result<Vec<String>> {
    let raw = ci_coverage::ci_run_commands_for_job(ci_yaml, manifest, job_id, step_prefix)?;
    ensure!(
        !raw.is_empty(),
        "job {job_id:?} has no test-running nextest commands to derive a list template from"
    );

    let mut templates = raw.iter().map(|cmd| to_list_command(cmd));
    let first = templates.next().expect("checked non-empty above")?;
    for other in templates {
        let other = other?;
        ensure!(
            other == first,
            "job {job_id:?}'s test-running commands do not share one argv shape — \
             {first:?} vs {other:?} — guard 2 cannot pick one of them arbitrarily",
        );
    }
    Ok(first)
}

// narrow_filter =======================================================================================================

/// A copy of `list_command` with its `-E` flag's value replaced by
/// `(<old>) & (<extra>)`. Errs if `list_command` has no `-E` flag.
pub(crate) fn narrow_filter(list_command: &[String], extra: &str) -> Result<Vec<String>> {
    let idx = list_command
        .iter()
        .position(|t| t == "-E")
        .context("list command has no -E flag to narrow")?;
    let value_idx = idx + 1;
    ensure!(value_idx < list_command.len(), "list command's -E flag has no value");

    let mut out = list_command.to_vec();
    out[value_idx] = format!("({}) & ({extra})", list_command[value_idx]);
    Ok(out)
}

// set_mismatch ========================================================================================================

/// Per binary-id, `(name_only, label_only)`: tests `name_matched` selected
/// that `label_matched` didn't, and vice versa. A binary in full agreement
/// (including both sides empty) contributes no entry.
pub(crate) fn set_mismatch(
    name_matched: &BTreeMap<String, BTreeSet<String>>,
    label_matched: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> {
    let empty = BTreeSet::new();
    let mut binary_ids: BTreeSet<&String> = BTreeSet::new();
    binary_ids.extend(name_matched.keys());
    binary_ids.extend(label_matched.keys());

    let mut out = BTreeMap::new();
    for binary_id in binary_ids {
        let names = name_matched.get(binary_id).unwrap_or(&empty);
        let labels = label_matched.get(binary_id).unwrap_or(&empty);
        let name_only: BTreeSet<String> = names.difference(labels).cloned().collect();
        let label_only: BTreeSet<String> = labels.difference(names).cloned().collect();
        if !name_only.is_empty() || !label_only.is_empty() {
            out.insert(binary_id.clone(), (name_only, label_only));
        }
    }
    out
}

// conformant_membership ===============================================================================================

/// Guard 2's pass/fail verdict, reduced to its two live listings so it is
/// unit-testable without a `cargo nextest list` subprocess. `Ok` only once
/// (a) at least one side matched something — a vacuous empty/empty pass
/// would defeat the guard exactly as a real divergence would — and (b) the two
/// sides agree exactly, binary-id for binary-id. Returns `label_matched` back on
/// success: the exact value [`verify`]'s `--record` branch writes out for
/// guard 3 to read, so any caller holding `Ok` already has proof its result is
/// not vacuously empty (an empty `--record` write would make guard 3's diff
/// trivially pass no matter what actually ran).
pub(crate) fn conformant_membership(
    name_matched: BTreeMap<String, BTreeSet<String>>,
    label_matched: BTreeMap<String, BTreeSet<String>>,
    job_id: &str,
    filter: &str,
) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let any_name_matched = name_matched.values().any(|s| !s.is_empty());
    let any_label_matched = label_matched.values().any(|s| !s.is_empty());
    ensure!(
        any_name_matched || any_label_matched,
        "job {job_id:?}: neither the nextest.toml filter {filter:?} nor the {LABEL_NAME:?} label selected \
         ANY test — guard 2 has nothing to verify, which defeats it as surely as a real divergence \
         would (bindreams/hole#894)"
    );

    let mismatches = set_mismatch(&name_matched, &label_matched);
    if mismatches.is_empty() {
        return Ok(label_matched);
    }

    let mut msg = format!(
        "job {job_id:?}: the .config/nextest.toml filter {filter:?} and the {LABEL_NAME:?} skuld label \
         select DIFFERENT tests — a rename or a missing/extra label has drifted the group's \
         membership (bindreams/hole#894):\n"
    );
    for (binary_id, (name_only, label_only)) in &mismatches {
        msg.push_str(&format!("  {binary_id}:\n"));
        for name in name_only {
            msg.push_str(&format!(
                "    matched by nextest.toml filter, missing the label: {name}\n"
            ));
        }
        for name in label_only {
            msg.push_str(&format!(
                "    carries the label, missing from the nextest.toml filter: {name}\n"
            ));
        }
    }
    bail!(msg)
}

// unbounded_scm_tests =================================================================================================

/// The integration binary whose tests wait on the real SCM or the start-type
/// lock with no bound of their own.
const SCM_BINARY: &str = "cutover_privileged";

/// What the `terminate-after` override in `.config/nextest.toml` matches by
/// name: the only bound those waits have.
const SCM_BOUND_PREFIX: &str = "cutover_global_net_state_";

/// The tests of [`SCM_BINARY`] in `membership` that the `terminate-after`
/// override does not match (`"<binary id>: <name>"`), so a hang in one would
/// run to the job wall instead of failing with the test's name. `membership` is
/// the label-matched set, so only a test that carries the `global_net_state`
/// label is seen: an unlabelled test of the binary is not reported here.
pub(crate) fn unbounded_scm_tests(membership: &BTreeMap<String, BTreeSet<String>>) -> Vec<String> {
    membership
        .iter()
        .filter(|(binary_id, _)| binary_id.ends_with(SCM_BINARY))
        .flat_map(|(binary_id, names)| {
            names
                .iter()
                .filter(|name| !name.starts_with(SCM_BOUND_PREFIX))
                .map(move |name| format!("{binary_id}: {name}"))
        })
        .collect()
}

// verify ==============================================================================================================

/// Run guard 2 for `job_id`: confirm the `global_net_state` test-group's
/// `max-threads` is still `1`, then confirm its nextest.toml name-substring
/// filter and its skuld label select the exact same live tests
/// ([`conformant_membership`]). Fails loudly, by exact test name in both
/// directions per binary, on any divergence.
///
/// `record` additionally writes the verified membership out for guard 3
/// ([`verify_executed`]) to read after the test steps have run — see this
/// module's doc for why guard 3 does not list it again itself. Written only
/// once the conformance check above has passed, so the file never carries a
/// set this guard would have rejected.
pub fn verify(repo_root: &Path, job_id: &str, step_prefix: Option<&str>, record: Option<&Path>) -> Result<()> {
    verify_with(repo_root, job_id, step_prefix, record, run_nextest_list)
}

/// [`verify`]'s body with its one subprocess call (`cargo nextest list`)
/// taken as a parameter, so it is unit-testable against a fake `list`
/// without a real nextest binary — the file reads above it are plain text
/// (ci.yaml, .config/nextest.toml, build.yaml), cheap to fixture directly.
pub(crate) fn verify_with(
    repo_root: &Path,
    job_id: &str,
    step_prefix: Option<&str>,
    record: Option<&Path>,
    list: impl Fn(&Path, &[String], Option<&str>) -> Result<BTreeMap<String, BTreeSet<String>>>,
) -> Result<()> {
    let ci_yaml = std::fs::read_to_string(repo_root.join(".github/workflows/ci.yaml")).context("read ci.yaml")?;
    let nextest_toml =
        std::fs::read_to_string(repo_root.join(".config/nextest.toml")).context("read .config/nextest.toml")?;
    let manifest = Manifest::parse(&std::fs::read_to_string(repo_root.join("build.yaml")).context("read build.yaml")?)
        .context("parse build.yaml")?;

    let cfg = group_config(&nextest_toml, LABEL_NAME)?;
    ensure!(
        cfg.max_threads == 1,
        "test-group {LABEL_NAME:?} has max-threads={}, not 1 — cross-binary serialization of the \
         global OS network state these tests mutate is OFF (bindreams/hole#894)",
        cfg.max_threads
    );

    let template = job_list_template(&ci_yaml, &manifest, job_id, step_prefix)?;
    let name_matched = list(repo_root, &narrow_filter(&template, &cfg.filter)?, None)?;
    let label_matched = list(repo_root, &template, Some(LABEL_NAME))?;

    let label_matched = conformant_membership(name_matched, label_matched, job_id, &cfg.filter)?;
    let unbounded = unbounded_scm_tests(&label_matched);
    ensure!(
        unbounded.is_empty(),
        "job {job_id:?}: tests of {SCM_BINARY} that wait on the real SCM or the start-type lock are not matched \
         by the `terminate-after` override (it matches names starting {SCM_BOUND_PREFIX:?}), so a hang in one \
         would run to the job wall:\n  {}",
        unbounded.join("\n  ")
    );
    println!(
        "xtask: global_net_state label conformance OK for job {job_id:?} — the nextest.toml \
         filter and the {LABEL_NAME:?} label select the exact same tests"
    );
    if let Some(path) = record {
        let path = absolutize(repo_root, path);
        write_expectation(
            &path,
            &Expectation {
                job: job_id.to_string(),
                tests: label_matched,
            },
        )?;
        println!(
            "xtask: recorded the group's membership for the execution proof at {}",
            path.display()
        );
    }
    Ok(())
}

// junit_executed_tests ================================================================================================

/// How a JUnit `<testcase>` ended, from its children.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// No `<failure>`, `<error>` or `<skipped>` child.
    Passed,
    /// A `<failure>` child.
    Failed,
    /// An `<error>` child: pytest writes one for a setup or teardown that raised, beside a passed call.
    Errored,
    /// A `<skipped>` child, whatever else it has.
    Skipped,
}

impl Outcome {
    /// Whether the test ran at all.
    pub(crate) fn ran(self) -> bool {
        match self {
            Self::Passed => true,
            Self::Failed => true,
            Self::Errored => true,
            Self::Skipped => false,
        }
    }

    /// Whether the test ran and every phase of it passed.
    pub(crate) fn passed(self) -> bool {
        match self {
            Self::Passed => true,
            Self::Failed => false,
            Self::Errored => false,
            Self::Skipped => false,
        }
    }
}

/// One `<testcase>` of a JUnit report.
#[derive(Debug)]
pub(crate) struct TestCase {
    pub(crate) classname: String,
    pub(crate) name: String,
    pub(crate) outcome: Outcome,
    /// Its `<properties>`, `(name, value)` in the file's order.
    pub(crate) properties: Vec<(String, String)>,
}

/// Every `<testcase>` of the JUnit report `xml`, in the file's order.
pub(crate) fn junit_testcases(xml: &str) -> Result<Vec<TestCase>> {
    let doc = Document::parse(xml).context("parsing JUnit XML report")?;

    let mut out = Vec::new();
    for node in doc.descendants().filter(|n| n.has_tag_name("testcase")) {
        let classname = node
            .attribute("classname")
            .context("JUnit report has a <testcase> with no classname attribute")?;
        let name = node
            .attribute("name")
            .context("JUnit report has a <testcase> with no name attribute")?;
        let has = |tag: &str| node.children().any(|c| c.is_element() && c.has_tag_name(tag));
        let outcome = if has("skipped") {
            Outcome::Skipped
        } else if has("error") {
            Outcome::Errored
        } else if has("failure") {
            Outcome::Failed
        } else {
            Outcome::Passed
        };
        let mut properties = Vec::new();
        for property in node
            .children()
            .filter(|c| c.has_tag_name("properties"))
            .flat_map(|p| p.children().filter(|c| c.has_tag_name("property")))
        {
            let key = property
                .attribute("name")
                .with_context(|| format!("JUnit report has a <property> with no name in {classname}::{name}"))?;
            let value = property
                .attribute("value")
                .with_context(|| format!("JUnit report has a <property> with no value in {classname}::{name}"))?;
            properties.push((key.to_owned(), value.to_owned()));
        }
        out.push(TestCase {
            classname: classname.to_owned(),
            name: name.to_owned(),
            outcome,
            properties,
        });
    }
    Ok(out)
}

/// Per `<testsuite>`'s testcases' `classname` — nextest emits the same
/// `binary_id` shape here as `cargo nextest list --message-format json`'s
/// map key (e.g. `hole-bridge::cutover_leak_privileged`), confirmed against
/// nextest-runner's own JUnit writer — the set of `name`s that appear as
/// EXECUTED: present in the report and carrying no `<skipped>` child. A
/// `<failure>` child still counts as executed; only `<skipped>` does not. On
/// the nextest version pinned by this repo, a test that did not run is simply
/// ABSENT from the report rather than present with a `<skipped>` child —
/// confirmed for both filter exclusion and fail-fast cancellation, so absence
/// is the signal [`set_missing`] actually keys on. [`Outcome::Skipped`] is
/// not reachable from nextest today; it is kept forward-defensive against
/// a JUnit producer that does emit them, not attributed to any nextest
/// config key — `[profile.default.junit].report-skipped` is not one; nextest
/// rejects it as an unrecognized key.
pub(crate) fn junit_executed_tests(xml: &str) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for case in junit_testcases(xml)? {
        if case.outcome.ran() {
            out.entry(case.classname).or_default().insert(case.name);
        }
    }
    Ok(out)
}

// set_missing =========================================================================================================

/// Per binary-id, the `expected` tests that `executed` doesn't have — the
/// one-directional counterpart of [`set_mismatch`]: `executed` may
/// legitimately be a superset (other labels ran in the same job), only
/// "selected but never ran" is a finding here.
pub(crate) fn set_missing(
    expected: &BTreeMap<String, BTreeSet<String>>,
    executed: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, BTreeSet<String>> {
    let empty = BTreeSet::new();
    let mut out = BTreeMap::new();
    for (binary_id, names) in expected {
        let ran = executed.get(binary_id).unwrap_or(&empty);
        let missing: BTreeSet<String> = names.difference(ran).cloned().collect();
        if !missing.is_empty() {
            out.insert(binary_id.clone(), missing);
        }
    }
    out
}

// merge_executed ======================================================================================================

/// Every test any lane's report says executed, merged per binary-id. The
/// group spans both `SKULD_LABELS` lanes, so this — not any single report —
/// is what the expectation is diffed against.
pub(crate) fn merge_executed(reports: &[BTreeMap<String, BTreeSet<String>>]) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for report in reports {
        for (binary_id, names) in report {
            out.entry(binary_id.clone()).or_default().extend(names.iter().cloned());
        }
    }
    out
}

// Recorded expectation ================================================================================================

/// The `global_net_state` group's live membership as guard 2 verified it,
/// handed across ci.yaml steps to guard 3.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Expectation {
    /// The ci.yaml job the listing was taken for — carried so guard 3's
    /// messages can name it without re-reading ci.yaml.
    pub job: String,
    /// Per binary-id, the test names the group contains.
    pub tests: BTreeMap<String, BTreeSet<String>>,
}

/// `path` if absolute, else resolved against `repo_root`.
pub(crate) fn absolutize(repo_root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        repo_root.join(path)
    }
}

pub(crate) fn write_expectation(path: &Path, expectation: &Expectation) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(expectation).context("serializing the recorded expectation")?;
    std::fs::write(path, json).with_context(|| format!("writing the recorded expectation to {}", path.display()))
}

pub(crate) fn read_expectation(path: &Path) -> Result<Expectation> {
    let json = std::fs::read_to_string(path).with_context(|| {
        format!(
            "reading the recorded {LABEL_NAME} expectation at {} — it is written by \
             `cargo xtask verify-global-net-state-labels --record`, which must run (and pass) \
             earlier in the same job",
            path.display()
        )
    })?;
    serde_json::from_str(&json).with_context(|| format!("parsing the recorded expectation at {}", path.display()))
}

// verify_executed =====================================================================================================

/// Run guard 3: read the `global_net_state` membership guard 2 recorded
/// before the test steps ran, then confirm every one of those tests appears
/// as executed (non-skipped) in at least one of `junit_paths` — the per-lane
/// JUnit reports each lane's own nextest profile wrote (see this module's
/// doc). Paths are resolved against `repo_root` when relative. Fails loudly,
/// by exact test name, on any that don't: proof the job didn't just SELECT
/// these tests but actually RAN them.
pub fn verify_executed(repo_root: &Path, expected_path: &Path, junit_paths: &[PathBuf]) -> Result<()> {
    ensure!(
        !junit_paths.is_empty(),
        "guard 3 needs at least one --junit report to read; with none it would confirm nothing \
         (bindreams/hole#999)"
    );

    let expectation = read_expectation(&absolutize(repo_root, expected_path))?;
    let job_id = &expectation.job;

    // Same defense as guard 2: a vacuously-empty expectation would make an
    // all-zero JUnit report pass just as cleanly as a real one.
    ensure!(
        expectation.tests.values().any(|s| !s.is_empty()),
        "job {job_id:?}: the recorded {LABEL_NAME:?} membership is EMPTY — guard 3 has nothing to confirm \
         actually ran, which defeats it as surely as a real execution gap would (bindreams/hole#999)"
    );

    let mut reports = Vec::new();
    for junit_path in junit_paths {
        let junit_abs = absolutize(repo_root, junit_path);
        let junit_xml = std::fs::read_to_string(&junit_abs)
            .with_context(|| format!("reading JUnit report at {}", junit_abs.display()))?;
        reports.push(junit_executed_tests(&junit_xml)?);
    }
    let executed = merge_executed(&reports);

    let missing = set_missing(&expectation.tests, &executed);
    if missing.is_empty() {
        let total: usize = expectation.tests.values().map(BTreeSet::len).sum();
        println!(
            "xtask: global_net_state execution proof OK for job {job_id:?} — all {total} {LABEL_NAME:?} test(s) \
             appear as executed (non-skipped) across {} lane report(s)",
            junit_paths.len()
        );
        return Ok(());
    }

    let missing_count: usize = missing.values().map(BTreeSet::len).sum();
    let mut msg = format!(
        "job {job_id:?}: {missing_count} {LABEL_NAME:?} test(s) were selected but do NOT appear as executed \
         (non-skipped) in any of this job's lane JUnit reports ({}) — a green job that silently ran zero (or \
         fewer than expected) of these tests (bindreams/hole#999):\n",
        junit_paths
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
    for (binary_id, names) in &missing {
        msg.push_str(&format!("  {binary_id}:\n"));
        for name in names {
            msg.push_str(&format!("    {name}\n"));
        }
    }
    bail!(msg)
}
