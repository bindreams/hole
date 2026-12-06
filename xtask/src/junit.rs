//! A JUnit report's test cases, as the commands that check a CI run's results read them.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use roxmltree::Document;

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

/// `path` if absolute, else resolved against `repo_root`.
pub(crate) fn absolutize(repo_root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        repo_root.join(path)
    }
}
