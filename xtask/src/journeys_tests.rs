use crate::journeys::{cells, gaps, marks, Gap, Journeys, Mark, RunKind};
use crate::manifest::{Arch, Os, Platform};

const WIN: Platform = Platform {
    os: Os::Windows,
    arch: Arch::Amd64,
};
const MAC_X64: Platform = Platform {
    os: Os::Darwin,
    arch: Arch::Amd64,
};
const MAC_ARM: Platform = Platform {
    os: Os::Darwin,
    arch: Arch::Arm64,
};
const SHIPPED: [Platform; 3] = [WIN, MAC_X64, MAC_ARM];

const INSTALLS: &str = "installs:
  windows/amd64: With msiexec
  darwin/amd64: Copied from the DMG
  darwin/arm64: Copied from the DMG
";

fn table(journeys: &str) -> String {
    format!("{INSTALLS}journeys:\n{journeys}")
}

const TWO: &str = "  - id: install
    does: Install the released file
  - id: lift-lockdown
    does: Lift a Lockdown block
";

fn load_err(text: &str) -> String {
    format!(
        "{:#}",
        Journeys::load(text, &SHIPPED).expect_err("the table must be refused")
    )
}

fn mark(test: &str, journey: &str, differs: &str) -> Mark {
    Mark {
        test: test.to_owned(),
        journey: journey.to_owned(),
        differs: differs.to_owned(),
    }
}

// Reading the table ===================================================================================================

#[skuld::test]
fn a_table_of_installs_and_journeys_loads() {
    let table = Journeys::load(&table(TWO), &SHIPPED).unwrap();
    assert_eq!(table.ids().collect::<Vec<_>>(), ["install", "lift-lockdown"]);
    assert_eq!(table.installs(WIN), "With msiexec");
    assert_eq!(table.installs(MAC_ARM), "Copied from the DMG");
}

#[skuld::test]
fn a_journey_with_cells_is_refused() {
    let text = table(
        "  - id: install
    does: Install
    cells:
      windows/amd64: none
",
    );
    assert!(load_err(&text).contains("cells"), "{}", load_err(&text));
}

#[skuld::test]
fn a_journey_without_does_is_refused() {
    let text = table("  - id: install\n");
    assert!(load_err(&text).contains("does"), "{}", load_err(&text));
}

#[skuld::test]
fn an_empty_does_is_refused() {
    let text = table("  - id: install\n    does: ' '\n");
    let err = load_err(&text);
    assert!(
        err.contains("journey `install`") && err.contains("`does` is empty"),
        "{err}"
    );
}

/// One form for an id, so no two ids that read the same load as two journeys.
#[skuld::test]
fn an_id_that_is_not_lowercase_letters_digits_and_hyphens_is_refused() {
    // Double-quoted YAML, so the escapes reach the reader as a tab and a zero-width space.
    for id in [
        "''",
        "' '",
        "'install '",
        "' install'",
        "\"install\\t\"",
        "\"install\\u200b\"",
        "Install",
        "'lift lockdown'",
    ] {
        let text = table(&format!(
            "  - id: install\n    does: Install\n  - id: {id}\n    does: Again\n"
        ));
        let err = load_err(&text);
        assert!(
            err.contains("journey 2") && err.contains("lowercase letters, digits and hyphens"),
            "{id}: {err}"
        );
    }
}

#[skuld::test]
fn a_blank_installs_text_is_refused() {
    let text =
        format!("installs:\n  windows/amd64: ' '\n  darwin/amd64: Copied\n  darwin/arm64: Copied\njourneys:\n{TWO}");
    let err = load_err(&text);
    assert!(err.contains("windows/amd64") && err.contains("empty"), "{err}");
}

#[skuld::test]
fn an_id_used_twice_is_refused() {
    let text = table(
        "  - id: install
    does: One
  - id: install
    does: Two
",
    );
    let err = load_err(&text);
    assert!(err.contains("journey `install`") && err.contains("twice"), "{err}");
}

#[skuld::test]
fn installs_for_a_platform_no_release_ships_for_is_refused() {
    let text = format!("{INSTALLS}  linux/amd64: Nothing\njourneys:\n{TWO}");
    let err = load_err(&text);
    assert!(err.contains("linux/amd64"), "{err}");
}

#[skuld::test]
fn installs_missing_a_shipped_platform_is_refused() {
    let text = format!("installs:\n  windows/amd64: With msiexec\n  darwin/amd64: Copied\njourneys:\n{TWO}");
    let err = load_err(&text);
    assert!(err.contains("no entry for darwin/arm64"), "{err}");
}

/// In `installs`, where nothing but the reader's policy refuses it.
#[skuld::test]
fn a_key_written_twice_is_refused() {
    let text = format!("{INSTALLS}  windows/amd64: Again\njourneys:\n{TWO}");
    Journeys::load(&text, &SHIPPED).expect_err("a repeated key must be refused");
}

/// In `installs`, where nothing but the reader's policy refuses it.
#[skuld::test]
fn a_merge_key_is_refused() {
    let text = format!(
        "installs:\n  darwin/amd64: Copied\n  darwin/arm64: Copied\n  <<: {{ windows/amd64: With msiexec }}\njourneys:\n{TWO}"
    );
    Journeys::load(&text, &SHIPPED).expect_err("a merge key must be refused");
}

/// On a row's mapping, where nothing but the reader's policy refuses it.
#[skuld::test]
fn a_custom_tag_is_refused() {
    let text = table("  - !custom\n    id: install\n    does: Install\n");
    Journeys::load(&text, &SHIPPED).expect_err("a custom tag must be refused");
}

// Reading a JUnit file ================================================================================================

/// The shape pytest 9's JUnit writer gives each outcome, as measured: the `journey` properties are on a test only
/// when it passed, except that a teardown error leaves them beside its `<error>`.
const JUNIT: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<testsuites name="pytest tests"><testsuite name="pytest" errors="1" failures="1" skipped="1" tests="5">
<testcase classname="tests.installed.test_lifecycle" name="test_unmarked" time="0.000"/>
<testcase classname="tests.installed.test_full_tunnel" name="test_page[galoshes]" time="0.000">
  <properties>
    <property name="journey" value="{&quot;id&quot;: &quot;connect&quot;, &quot;differs&quot;: &quot;With `hole proxy start` &lt;#1384&gt;&quot;}"/>
    <property name="journey" value="{&quot;id&quot;: &quot;install&quot;, &quot;differs&quot;: &quot;&quot;}"/>
    <property name="other" value="ignored"/>
  </properties>
</testcase>
<testcase classname="tests.installed.test_full_tunnel" name="test_failed" time="0.000">
  <failure message="assert False">trace</failure>
</testcase>
<testcase classname="tests.installed.test_full_tunnel" name="test_skipped" time="0.000">
  <skipped type="pytest.skip" message="no">here</skipped>
</testcase>
<testcase classname="tests.installed.test_full_tunnel" name="test_teardown_error" time="0.000">
  <properties>
    <property name="journey" value="{&quot;id&quot;: &quot;connect&quot;, &quot;differs&quot;: &quot;d&quot;}"/>
  </properties>
  <error message="failed on teardown">trace</error>
</testcase>
</testsuite></testsuites>
"#;

#[skuld::test]
fn a_passed_test_gives_one_mark_per_journey_property() {
    let test = "tests.installed.test_full_tunnel::test_page[galoshes]";
    assert_eq!(
        marks(JUNIT).unwrap(),
        [
            mark(test, "connect", "With `hole proxy start` <#1384>"),
            mark(test, "install", ""),
        ]
    );
}

#[skuld::test]
fn a_journey_property_that_is_not_an_id_and_differs_is_an_error() {
    for value in [
        "connect",
        "{&quot;id&quot;: &quot;connect&quot;}",
        "{&quot;id&quot;: &quot;connect&quot;, &quot;differs&quot;: &quot;&quot;, &quot;x&quot;: 1}",
    ] {
        let xml = format!(
            r#"<testsuites><testsuite><testcase classname="c" name="n">
<properties><property name="journey" value="{value}"/></properties>
</testcase></testsuite></testsuites>"#
        );
        let err = format!("{:#}", marks(&xml).expect_err(value));
        assert!(err.contains("c::n"), "{err}");
    }
}

#[skuld::test]
fn a_skipped_or_failed_test_with_a_journey_property_gives_no_mark() {
    for child in [
        r#"<skipped type="pytest.skip" message="no"/>"#,
        r#"<skipped type="pytest.xfail" message="x"/>"#,
        r#"<failure message="f"/>"#,
        r#"<error message="e"/>"#,
    ] {
        let xml = format!(
            r#"<testsuites><testsuite><testcase classname="c" name="n">
<properties><property name="journey" value="{{&quot;id&quot;: &quot;j&quot;, &quot;differs&quot;: &quot;&quot;}}"/></properties>
{child}</testcase></testsuite></testsuites>"#
        );
        assert_eq!(marks(&xml).unwrap(), [], "{child}");
    }
}

// Building cells ======================================================================================================

#[skuld::test]
fn each_journey_gets_the_tests_that_passed_it() {
    let table = Journeys::load(&table(TWO), &SHIPPED).unwrap();
    let found = [
        mark("a::one", "install", "By msiexec"),
        mark("a::two", "install", ""),
        mark("b::three", "other", "x"),
    ];
    let cells = cells(&table, &found);
    let shown: Vec<(&str, Vec<&str>)> = cells
        .iter()
        .map(|cell| (cell.journey, cell.marks.iter().map(|m| m.test.as_str()).collect()))
        .collect();
    assert_eq!(
        shown,
        [("install", vec!["a::one", "a::two"]), ("lift-lockdown", vec![])]
    );
}

#[skuld::test]
fn a_journey_no_test_passed_is_empty_and_an_unknown_id_is_named() {
    let table = Journeys::load(&table(TWO), &SHIPPED).unwrap();
    let found = [mark("a::one", "install", ""), mark("b::two", "lift-lockdwn", "")];
    assert_eq!(
        gaps(&table, &found),
        [
            Gap::Empty {
                journey: "lift-lockdown".to_owned()
            },
            Gap::Unknown {
                journey: "lift-lockdwn".to_owned(),
                test: "b::two".to_owned()
            },
        ]
    );
}

#[skuld::test]
fn every_journey_passed_leaves_no_gap() {
    let table = Journeys::load(&table(TWO), &SHIPPED).unwrap();
    let found = [mark("a::one", "install", ""), mark("b::two", "lift-lockdown", "")];
    assert_eq!(gaps(&table, &found), []);
}

// Which gaps fail which run ===========================================================================================

#[skuld::test]
fn which_gaps_fail_which_run() {
    let empty = Gap::Empty {
        journey: "j".to_owned(),
    };
    let unknown = Gap::Unknown {
        journey: "j".to_owned(),
        test: "c::n".to_owned(),
    };
    let ordinary = RunKind::of(None).unwrap();
    let other_track = RunKind::of(Some("releases/galoshes/v0.3.2")).unwrap();
    let hole = RunKind::of(Some("releases/hole/v0.7.3")).unwrap();
    for (kind, gap, fails) in [
        (ordinary, &empty, false),
        (ordinary, &unknown, true),
        (other_track, &empty, false),
        (other_track, &unknown, true),
        (hole, &empty, true),
        (hole, &unknown, true),
    ] {
        assert_eq!(kind.fails(gap), fails, "{kind:?} {gap:?}");
    }
}
