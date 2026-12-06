//! `cargo xtask verify-journeys`: the journeys a person takes with the installed product
//! (`tests/installed/journeys.yaml`) against the tests the installed lanes' result files show as passed.
//!
//! The table names the journeys. A test joins one with a `journey` marker (`tests/installed/journey_marker.py`), which
//! writes the journey's id and how the test differs from it into the lane's JUnit file when the test passes.
//! [`marks`] reads a run's JUnit files, [`cells`] groups the marks by journey, [`gaps`] lists what the run did not
//! prove, and [`RunKind::fails`] decides which gaps stop the step.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{bail, ensure, Context, Result};
use indexmap::IndexMap;
use serde::Deserialize;
use xtask_lib::version::{display_version, parse_release_tag, Group};

use crate::junit::{absolutize, junit_testcases};
use crate::manifest::Platform;
use crate::stage_release::shipped;

/// The table, relative to the repo root.
const TABLE: &str = "tests/installed/journeys.yaml";

/// The JUnit property the `journey` marker writes, one per journey a passed test ran.
const PROPERTY: &str = "journey";

// Loaded table ========================================================================================================

/// The loaded table. `installs` has an entry for exactly the platforms a `hole` release ships for.
#[derive(Debug)]
pub(crate) struct Journeys {
    installs: IndexMap<Platform, String>,
    journeys: Vec<String>,
}

impl Journeys {
    /// The journeys' ids, in the table's order.
    pub(crate) fn ids(&self) -> impl Iterator<Item = &str> {
        self.journeys.iter().map(String::as_str)
    }

    /// How `platform`'s lane installs the product, where that is not how a person does.
    pub(crate) fn installs(&self, platform: Platform) -> &str {
        self.installs
            .get(&platform)
            .expect("`Journeys::load` gave `installs` every shipped platform, and `verify` checks the platform is one")
    }
}

// Loading =============================================================================================================

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTable {
    installs: IndexMap<String, String>,
    journeys: Vec<RawJourney>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawJourney {
    id: String,
    does: String,
}

/// The reader's policy: a key written twice anywhere in the file is an error, and so are the YAML features the table
/// has no use for (a custom tag, a merge key). The core tags (`!!str` and the like) pass.
fn reader_config() -> noyalib::ParserConfig {
    noyalib::ParserConfig::new()
        .duplicate_key_policy(noyalib::DuplicateKeyPolicy::Error)
        .merge_key_policy(noyalib::MergeKeyPolicy::Error)
        .with_policy(noyalib::policy::DenyTags)
}

impl Journeys {
    /// Parse and validate `text` against `shipped`, the platforms a `hole` release ships for. An error names the row.
    pub(crate) fn load(text: &str, shipped: &[Platform]) -> Result<Self> {
        let raw: RawTable = noyalib::from_str_with_config(text, &reader_config()).context("parsing the table")?;
        check_platforms("`installs`", raw.installs.keys(), shipped)?;
        for (platform, text) in &raw.installs {
            ensure!(!text.trim().is_empty(), "`installs` of {platform} is empty");
        }
        let installs = raw
            .installs
            .into_iter()
            .map(|(platform, text)| (platform.parse().expect("checked by `check_platforms`"), text))
            .collect();

        let mut ids = BTreeSet::new();
        let mut journeys = Vec::new();
        for (n, row) in (1..).zip(raw.journeys) {
            let id = row.id;
            let slug = !id.is_empty()
                && id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            ensure!(
                slug,
                "journey {n}: the id {id:?} is not lowercase letters, digits and hyphens"
            );
            ensure!(ids.insert(id.clone()), "journey `{id}`: the id is used twice");
            ensure!(!row.does.trim().is_empty(), "journey `{id}`: `does` is empty");
            journeys.push(id);
        }
        Ok(Self { installs, journeys })
    }
}

/// `keys`, which the reader has made distinct, are exactly the `shipped` platforms: no missing one, no extra.
fn check_platforms<'a>(what: &str, keys: impl Iterator<Item = &'a String>, shipped: &[Platform]) -> Result<()> {
    let mut seen = Vec::new();
    for key in keys {
        let platform: Platform = key
            .parse()
            .with_context(|| format!("{what}: platform {key:?} is not <os>/<arch>"))?;
        ensure!(
            shipped.contains(&platform),
            "{what}: {platform} is not a platform a `hole` release ships for ({})",
            join(shipped)
        );
        seen.push(platform);
    }
    for platform in shipped {
        ensure!(seen.contains(platform), "{what}: no entry for {platform}");
    }
    Ok(())
}

fn join(platforms: &[Platform]) -> String {
    platforms.iter().map(Platform::to_string).collect::<Vec<_>>().join(", ")
}

// Reading a run =======================================================================================================

/// One journey a passed test ran, as the `journey` marker wrote it into a JUnit file.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Mark {
    /// The test, `<classname>::<name>`.
    pub(crate) test: String,
    pub(crate) journey: String,
    /// How the test differs from the person's journey; empty when nothing does.
    pub(crate) differs: String,
}

/// The value of a `journey` property.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMark {
    id: String,
    differs: String,
}

/// The marks of the tests that passed in the JUnit file `xml`. A test that failed, errored or was skipped gives none,
/// whatever properties it carries.
pub(crate) fn marks(xml: &str) -> Result<Vec<Mark>> {
    let mut out = Vec::new();
    for case in junit_testcases(xml)? {
        if !case.outcome.passed() {
            continue;
        }
        let test = format!("{}::{}", case.classname, case.name);
        for (name, value) in &case.properties {
            if name != PROPERTY {
                continue;
            }
            let raw: RawMark = serde_json::from_str(value).with_context(|| {
                format!("{test}: the `{PROPERTY}` property {value:?} is not {{\"id\": ..., \"differs\": ...}}")
            })?;
            out.push(Mark {
                test: test.clone(),
                journey: raw.id,
                differs: raw.differs,
            });
        }
    }
    Ok(out)
}

// Cells and gaps ======================================================================================================

/// A journey on this run's platform, with the marks of the tests that passed it.
#[derive(Debug)]
pub(crate) struct Cell<'a> {
    pub(crate) journey: &'a str,
    pub(crate) marks: Vec<&'a Mark>,
}

/// One cell per journey of `table`, in its order.
pub(crate) fn cells<'a>(table: &'a Journeys, marks: &'a [Mark]) -> Vec<Cell<'a>> {
    table
        .ids()
        .map(|journey| Cell {
            journey,
            marks: marks.iter().filter(|mark| mark.journey == journey).collect(),
        })
        .collect()
}

/// What this platform's run did not prove.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Gap {
    /// No test that passed runs the journey on this platform.
    Empty { journey: String },
    /// A test names a journey the table does not hold.
    Unknown { journey: String, test: String },
}

/// The journeys of `table` no mark proves, then the marks that name a journey it does not hold.
pub(crate) fn gaps(table: &Journeys, marks: &[Mark]) -> Vec<Gap> {
    let empty = cells(table, marks)
        .into_iter()
        .filter(|cell| cell.marks.is_empty())
        .map(|cell| Gap::Empty {
            journey: cell.journey.to_owned(),
        });
    let unknown = marks
        .iter()
        .filter(|mark| !table.ids().any(|id| id == mark.journey))
        .map(|mark| Gap::Unknown {
            journey: mark.journey.clone(),
            test: mark.test.clone(),
        });
    empty.chain(unknown).collect()
}

// The kind of run =====================================================================================================

/// What the step is checking for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum RunKind {
    /// A pull request, a push to `main`, a release of another track.
    Ordinary,
    /// A release of `hole`.
    HoleRelease,
}

impl RunKind {
    pub(crate) fn of(tag: Option<&str>) -> Result<Self> {
        let Some(tag) = tag else { return Ok(Self::Ordinary) };
        let (group, _) = parse_release_tag(tag)?;
        Ok(match group {
            Group::Hole => Self::HoleRelease,
            Group::Garter => Self::Ordinary,
            Group::Galoshes => Self::Ordinary,
            Group::ExRay => Self::Ordinary,
        })
    }

    /// What this kind of run does with a gap, for the first line of the command's output.
    fn describe(self) -> &'static str {
        match self {
            Self::Ordinary => {
                "a test naming a journey the table does not hold fails the step, a journey with no test does not"
            }
            Self::HoleRelease => {
                "a test naming a journey the table does not hold and a journey with no test both fail the step"
            }
        }
    }

    /// Which gaps stop the step in this kind of run.
    pub(crate) fn fails(self, gap: &Gap) -> bool {
        match (self, gap) {
            (Self::Ordinary, Gap::Empty { .. }) => false,
            (Self::Ordinary, Gap::Unknown { .. }) => true,
            (Self::HoleRelease, Gap::Empty { .. }) => true,
            (Self::HoleRelease, Gap::Unknown { .. }) => true,
        }
    }
}

// The commands ========================================================================================================

/// The table, loaded against the platforms a `hole` release ships for, and those platforms.
fn load_table(repo_root: &Path) -> Result<(Journeys, Vec<Platform>)> {
    let manifest = crate::load_manifest_at(repo_root)?;
    let platforms: Vec<Platform> = shipped(Group::Hole, &display_version(repo_root, Group::Hole), &manifest)?
        .into_iter()
        .map(|assets| assets.platform)
        .collect();
    let table_path = repo_root.join(TABLE);
    let text = std::fs::read_to_string(&table_path).with_context(|| format!("reading {}", table_path.display()))?;
    let table = Journeys::load(&text, &platforms).with_context(|| format!("loading {TABLE}"))?;
    Ok((table, platforms))
}

/// Run `cargo xtask journey-ids`: print the table's journey ids as a JSON array, for the `journey` marker's check.
pub fn print_ids(repo_root: &Path) -> Result<()> {
    let (table, _) = load_table(repo_root)?;
    let ids: Vec<&str> = table.ids().collect();
    println!("{}", serde_json::to_string(&ids).expect("a list of strings serializes"));
    Ok(())
}

/// Run `cargo xtask verify-journeys`. `results` is the folder of the lanes' JUnit files, relative to `repo_root`
/// unless absolute; `tag` is the release being cut, if any.
pub fn verify(repo_root: &Path, results: &Path, tag: Option<&str>) -> Result<()> {
    let kind = RunKind::of(tag)?;
    println!(
        "xtask: verify-journeys: {}; {}",
        tag.map_or_else(|| "no release tag".to_owned(), |tag| format!("release tag {tag}")),
        kind.describe()
    );

    let platform = Platform::host().context("unknown host platform")?;
    let (table, platforms) = load_table(repo_root)?;
    ensure!(
        platforms.contains(&platform),
        "this run is on {platform}, which no `hole` release ships for ({}): run the step on one of them",
        join(&platforms)
    );

    let found = read_results(&absolutize(repo_root, results))?;
    println!(
        "xtask: verify-journeys: {platform} installs: {}",
        table.installs(platform)
    );
    for cell in cells(&table, &found) {
        if cell.marks.is_empty() {
            println!("  {}: none", cell.journey);
            continue;
        }
        println!("  {}:", cell.journey);
        for mark in cell.marks {
            let differs = if mark.differs.is_empty() {
                "nothing"
            } else {
                &mark.differs
            };
            println!("    {}; differs: {differs}", mark.test);
        }
    }

    let all = gaps(&table, &found);
    let failing: Vec<&Gap> = all.iter().filter(|gap| kind.fails(gap)).collect();
    if failing.is_empty() {
        let empty = all.iter().filter(|gap| matches!(gap, Gap::Empty { .. })).count();
        println!(
            "xtask: verify-journeys: {empty} of {} journeys have no test on {platform}",
            table.journeys.len()
        );
        return Ok(());
    }

    let mut message = format!(
        "{} gap(s) on {platform} stop this run; the table is {TABLE}:\n",
        failing.len()
    );
    for gap in failing {
        match gap {
            Gap::Empty { journey } => message.push_str(&format!("  journey `{journey}` has no test on {platform}\n")),
            Gap::Unknown { journey, test } => message.push_str(&format!(
                "  {test} names journey `{journey}`, which the table does not hold\n"
            )),
        }
    }
    bail!("{message}")
}

/// The marks in every JUnit file in `folder`. A folder with no such file proves nothing, so it is an error.
fn read_results(folder: &Path) -> Result<Vec<Mark>> {
    let mut files = Vec::new();
    for entry in
        std::fs::read_dir(folder).with_context(|| format!("reading the results folder {}", folder.display()))?
    {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "xml") {
            files.push(path);
        }
    }
    files.sort();
    ensure!(
        !files.is_empty(),
        "no JUnit file (*.xml) in {}: the installed lanes write theirs there",
        folder.display()
    );
    let mut out = Vec::new();
    for path in files {
        let xml =
            std::fs::read_to_string(&path).with_context(|| format!("reading JUnit report at {}", path.display()))?;
        out.extend(marks(&xml).with_context(|| format!("reading JUnit report at {}", path.display()))?);
    }
    Ok(out)
}

#[cfg(test)]
#[path = "journeys_tests.rs"]
mod journeys_tests;
