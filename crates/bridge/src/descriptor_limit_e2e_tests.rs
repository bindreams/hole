//! `hole bridge run` itself raises its limit on open files, before it opens a socket.
//!
//! Requires the staged dist binary.

use std::path::Path;
use std::time::Duration;

use rlimit::Resource;

use crate::test_support::bridge_log::read_once;
use crate::test_support::dist_fixture::*;
use crate::test_support::dist_harness::{command_under_ulimit, DistHarness};
use crate::test_support::rt;
use crate::test_support::skuld_fixtures::*;

/// The soft limit launchd gives a service.
const LAUNCHD_SOFT_LIMIT: u64 = 256;
/// What the bridge logs once it serves its socket.
const SERVING: &str = "IPC server listening";

#[skuld::test(labels = [DIST_BIN])]
fn bridge_run_raises_the_limit_on_open_files_before_it_opens_a_socket(#[fixture(dist_dir)] dist: &Path) {
    rt().block_on(run(dist));
}

async fn run(dist: &Path) {
    let hard = Resource::NOFILE.get().expect("read the limit").1;
    assert!(
        hard > LAUNCHD_SOFT_LIMIT,
        "precondition: no room above the soft limit (hard limit {hard})"
    );
    // `-S`: the soft limit alone.
    let mut harness = DistHarness::spawn_with(dist, |hole| {
        command_under_ulimit(&format!("-S -n {LAUNCHD_SOFT_LIMIT}"), hole)
    })
    .await
    .expect("HARNESS: spawn DistHarness");

    // The bridge writes its log from a queue, in order: once this line is there, so is every earlier one.
    let log = harness.log_file();
    let text = loop {
        let exited = harness.has_exited();
        let read = read_once(&log);
        if read.text.contains(SERVING) {
            break read.text;
        }
        assert!(
            !exited,
            "the bridge exited before it served: {:?}\n{}",
            read.failures, read.text
        );
        // Paced re-check: no event announces a line in another process's log.
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    let lines: Vec<&str> = text.lines().collect();
    let raised = lines
        .iter()
        .position(|line| line.ends_with(": limit on open files:"))
        .unwrap_or_else(|| panic!("no `limit on open files` line:\n{text}"));
    // The line's fields follow it, indented.
    let field = |name: &str| -> u64 {
        lines[raised + 1..]
            .iter()
            .take_while(|line| line.starts_with("  "))
            .find_map(|line| line.trim_start().strip_prefix(name)?.strip_prefix(": ")?.parse().ok())
            .unwrap_or_else(|| panic!("no `{name}` under the line:\n{text}"))
    };
    assert_eq!(field("old"), LAUNCHD_SOFT_LIMIT);
    assert!(field("new") > LAUNCHD_SOFT_LIMIT, "the limit was not raised:\n{text}");
    let socket = lines
        .iter()
        .position(|line| line.contains("socket") || line.contains("IPC"))
        .expect("the serving line is in the log");
    assert!(
        raised < socket,
        "the bridge opened its socket before it raised the limit:\n{text}"
    );
}
