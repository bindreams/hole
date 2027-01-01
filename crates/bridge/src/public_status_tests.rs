use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::process::{Child, Command, Stdio};

use super::*;
use crate::test_support::log_capture::logs_of;

#[cfg(target_os = "macos")]
pub(crate) use super::macos::macos_tests::{start_time_of_this_process, StatusPlace};
#[cfg(target_os = "windows")]
pub(crate) use super::windows::windows_tests::{start_time_of_this_process, StatusPlace};

const CONNECTED: PublicStatus = PublicStatus {
    connection: PublicConnection::Connected,
    block: PublicBlock::On,
};

pub(crate) fn connected() -> Publication {
    Publication {
        status: CONNECTED,
        edition: Edition::mint(),
    }
}

/// A line of a process that started at `started`, with `connection` and `block` as they are written.
fn line(version: u32, started: u64, connection: &str, block: &str) -> String {
    let pid = std::process::id();
    format!(
        r#"{{"version":{version},"edition":"e1","pid":{pid},"started":"{started}","connection":{connection},"block":{block}}}"#
    )
}

#[skuld::test]
fn the_line_reads_as_documented() {
    let place = StatusPlace::new("documented");
    let publication = Publication {
        status: CONNECTED,
        edition: "e1".parse().unwrap(),
    };

    place.writer().publish(&publication).unwrap();

    let expected = line(1, start_time_of_this_process(), r#""connected""#, r#""on""#);
    assert_eq!(place.text(), Some(expected));
}

#[skuld::test]
fn what_was_published_is_read_back() {
    use {PublicBlock as Block, PublicConnection as Connection};
    let place = StatusPlace::new("read-back");
    for (connection, connection_text) in [
        (Connection::Connected, r#""connected""#),
        (Connection::Connecting, r#""connecting""#),
        (Connection::Disconnecting, r#""disconnecting""#),
        (Connection::Disconnected, r#""disconnected""#),
    ] {
        for (block, block_text) in [
            (Block::On, r#""on""#),
            (Block::Off, r#""off""#),
            (Block::Unknown, r#""unknown""#),
        ] {
            let publication = Publication {
                status: PublicStatus { connection, block },
                edition: Edition::mint(),
            };

            place.writer().publish(&publication).unwrap();

            assert_eq!(place.reader().read(), Some(publication));
            let text = place.text().unwrap();
            for part in [
                format!(r#""connection":{connection_text}"#),
                format!(r#""block":{block_text}"#),
            ] {
                assert!(text.contains(&part), "{part} is not in {text}");
            }
        }
    }
}

// The process that published ==========================================================================================

const CHILD_ENV: &str = "HOLE_PUBLIC_STATUS_TEST_PLACE";

/// Child-side entry, dispatched from `lib.rs`'s test `main`: publishes to the place [`CHILD_ENV`] names, says so, and
/// runs until its stdin ends.
pub(crate) fn maybe_run() {
    let Ok(place) = std::env::var(CHILD_ENV) else { return };
    StatusPlace::writer_at(&place).publish(&connected()).expect("publish");
    println!("published");
    std::io::stdout().flush().expect("flush");
    let _ = std::io::stdin().read(&mut [0]);
    std::process::exit(0);
}

/// A process that has published to `place` and runs.
fn another_writer(place: &StatusPlace) -> Child {
    #[allow(clippy::disallowed_methods)] // this test binary, not an OS tool
    let mut child = Command::new(std::env::current_exe().expect("this test binary"))
        .env(CHILD_ENV, place.name())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start the writer");
    let mut said = String::new();
    BufReader::new(child.stdout.as_mut().expect("piped"))
        .read_line(&mut said)
        .expect("read what the writer says");
    assert_eq!(said.trim_end(), "published");
    child
}

#[skuld::test]
fn a_dead_writer_is_not_current() {
    let place = StatusPlace::new("dead-writer");
    let mut writer = another_writer(&place);
    assert_eq!(place.reader().read().map(|read| read.status), Some(CONNECTED));

    writer.kill().expect("end the writer");
    writer.wait().expect("wait for the writer");

    assert!(place.text().is_some(), "precondition: its line is still there");
    assert_eq!(place.reader().read(), None);
}

#[skuld::test]
fn a_live_process_with_another_start_time_is_not_current() {
    let place = StatusPlace::new("another-start");
    let started = start_time_of_this_process();
    place.put_text(&line(1, started, r#""connected""#, r#""on""#));
    assert_eq!(place.reader().read().map(|read| read.status), Some(CONNECTED));

    place.put_text(&line(1, started - 1, r#""connected""#, r#""on""#));

    assert_eq!(place.reader().read(), None);
}

/// A process that only may have ended is not one that runs.
#[skuld::test]
fn only_a_line_of_a_process_that_runs_is_current() {
    for (writer, current) in [
        (Liveness::Alive, true),
        (Liveness::Dead, false),
        (Liveness::Unknown, false),
    ] {
        assert_eq!(runs(writer).is_ok(), current, "{writer:?}");
    }
}

// What is there =======================================================================================================

#[skuld::test]
fn what_cannot_be_understood() {
    let place = StatusPlace::new("understood");
    let started = start_time_of_this_process();
    let good = line(1, started, r#""connected""#, r#""on""#);
    let with_block = |block| {
        Some(PublicStatus {
            connection: PublicConnection::Connected,
            block,
        })
    };
    for (what, text, expected) in [
        ("the control", good.clone(), with_block(PublicBlock::On)),
        ("a newer version", line(2, started, r#""connected""#, r#""on""#), None),
        ("a cut-short line", good[..good.len() - 1].to_owned(), None),
        ("an empty line", String::new(), None),
        ("no block", good.replace(r#","block":"on""#, ""), None),
        ("no edition", good.replace(r#""edition":"e1","#, ""), None),
        (
            "a start time that is a number",
            good.replace(&format!(r#""{started}""#), &started.to_string()),
            None,
        ),
        (
            "an unknown connection",
            line(1, started, r#""asleep""#, r#""on""#),
            None,
        ),
        (
            "an unknown block",
            line(1, started, r#""connected""#, r#""half""#),
            with_block(PublicBlock::Unknown),
        ),
        (
            "an unknown field",
            good.replace('{', r#"{"new":{"a":[1]},"#),
            with_block(PublicBlock::On),
        ),
    ] {
        place.put_text(&text);
        let mut read = None;
        let log = logs_of(|| read = place.reader().read());
        assert_eq!(read.map(|read| read.status), expected, "{what}: {text}");
        let refusals = log.matches("DEBUG").count();
        assert_eq!(refusals, usize::from(expected.is_none()), "{what}: {log}");
        assert!(!log.contains("asleep"), "no text of the line: {log}");
    }
}

#[skuld::test]
fn no_place_and_no_line_are_not_current() {
    let place = StatusPlace::new("nothing");
    assert_eq!(place.reader().read(), None, "no place");

    place.writer().publish(&connected()).unwrap();
    place.writer().withdraw().unwrap();

    assert_eq!(place.reader().read(), None, "no line");
}

#[skuld::test]
fn a_withdrawn_line_is_gone() {
    let place = StatusPlace::new("withdrawn");
    let writer = place.writer();
    writer.withdraw().expect("there is no place");
    writer.publish(&connected()).unwrap();
    assert!(place.text().is_some());

    writer.withdraw().unwrap();

    assert_eq!(place.text(), None);
    writer.withdraw().expect("there is no line");
}

#[skuld::test]
fn an_open_reader_does_not_stop_the_next_one() {
    let place = StatusPlace::new("open-reader");
    let writer = place.writer();
    writer.publish(&connected()).unwrap();
    let _held = place.hold_open();
    let next = Publication {
        status: PublicStatus {
            connection: PublicConnection::Disconnected,
            block: PublicBlock::Off,
        },
        edition: Edition::mint(),
    };

    writer.publish(&next).unwrap();

    assert_eq!(place.reader().read(), Some(next));
    writer.withdraw().unwrap();
    assert_eq!(place.text(), None);
}
