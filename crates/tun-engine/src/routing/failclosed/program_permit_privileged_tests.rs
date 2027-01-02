//! Privileged-lane proof of which programs the standing WFP cover lets out: the ones it names reach any address, and a
//! copy of the same program under another name does not. Gated like `lockdown_privileged_tests`.
//!
//! Each program is a copy of Windows' own `curl.exe`, since WFP knows a program by its file. Those that are let out
//! probe the same address before and after every one that must be blocked, so an address that is down is never read as a
//! block.
//!
//! COUPLED NAMES: `.config/nextest.toml` puts these tests into `global_net_state` by the prefix
//! `windows_lockdown_lets_out_`.

// These run copies of `curl.exe` at absolute paths; production starts none of them.
#![allow(clippy::disallowed_methods)]

use std::path::PathBuf;
use std::process::{Command, Stdio};

use hole_test_observability::egress::{self, Failure};

use super::cover_oracle::held_covers;
use super::permit_scenario::permit_scenario;
use super::*;
use crate::{TunIdentity, GLOBAL_NET_STATE, TUN};

const SERVER: &str = "1.1.1.1";
const SERVER_TLS: &str = "1.1.1.1:443";
/// An address no permit names. It answers HTTPS.
const OTHER_TLS: &str = "8.8.8.8:443";

/// A folder of programs, each to be told apart by its path only.
struct Programs(tempfile::TempDir);

impl Programs {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn install(&self, name: &str) -> PathBuf {
        let curl = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\curl.exe");
        let path = self.path(name);
        std::fs::copy(&curl, &path)
            .unwrap_or_else(|e| panic!("HARNESS: {} to {}: {e}", curl.display(), path.display()));
        path
    }
}

/// Whether [`OTHER_TLS`] answers `program`. The bounds are those of a remote host that never answers.
fn reaches(program: &Path) -> bool {
    Command::new(program)
        .args(["--silent", "--insecure", "--head", "--noproxy", "*"])
        .args(["--connect-timeout", "5", "--max-time", "10"])
        .arg(format!("https://{OTHER_TLS}/"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("HARNESS: {}: {e}", program.display()))
        .success()
}

/// Each of `let_out` reaches [`OTHER_TLS`] around each of `blocked`, which do not.
fn judge(let_out: &[&Path], blocked: &[&Path]) -> Result<(), Failure> {
    let own = || -> Vec<bool> { let_out.iter().map(|program| reaches(program)).collect() };
    let mut vouches = vec![egress::probe(SERVER_TLS).is_ok()];
    let mut answers = vec![own()];
    for program in blocked {
        if reaches(program) {
            return Err(Failure::Defect(format!(
                "{} got out to {OTHER_TLS}, which no permit names",
                program.display()
            )));
        }
        answers.push(own());
    }
    vouches.push(egress::probe(SERVER_TLS).is_ok());
    if answers.iter().flatten().all(|answered| *answered) {
        return Ok(());
    }
    Err(Failure::Failed {
        why: format!("{let_out:?} to {OTHER_TLS}: {answers:?}, with the server's permit reading {vouches:?}"),
        targets: if vouches.iter().all(|answered| *answered) {
            vec![OTHER_TLS.to_owned()]
        } else {
            Vec::new()
        },
    })
}

/// The hosts answer, every program of `programs` can run the probe, and no cover is held.
fn wait_for_baseline(state_dir: &Path, programs: &[&Path]) {
    egress::wait_for_egress("pre-cover baseline", &[SERVER_TLS, OTHER_TLS], &|| {
        held_covers(state_dir)
    });
    for program in programs {
        assert!(
            reaches(program),
            "HARNESS: with no cover, {OTHER_TLS} does not answer {}",
            program.display()
        );
    }
}

fn assert_restored(state_dir: &Path) {
    egress::assert_egress_restored("the release", &[OTHER_TLS], SERVER_TLS, &|| held_covers(state_dir));
}

fn own(programs: &[&Path]) -> OwnPrograms {
    OwnPrograms::of_files(programs.iter().map(|program| program.to_path_buf()).collect())
}

fn engage(state_dir: &Path, programs: &[&Path]) -> Cover {
    engage_lockdown(
        &CoverLock::acquire(state_dir),
        SERVER.parse().unwrap(),
        &TunIdentity::synthetic(1, "hole-tun-absent"),
        Some(&own(programs)),
        None,
    )
    .expect("engage the real WFP lockdown cover")
}

/// One filter names both programs, so this is where conditions on one field prove to hold when any of them does.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn windows_lockdown_lets_out_each_program_it_names_and_no_other() {
    let dir = tempfile::tempdir().unwrap();
    let programs = Programs::new();
    let [first, second, stranger] = ["first.exe", "second.exe", "stranger.exe"].map(|name| programs.install(name));
    wait_for_baseline(dir.path(), &[&first, &second, &stranger]);
    permit_scenario("two programs", dir.path(), SERVER_TLS, &[OTHER_TLS], || {
        let _cover = engage(dir.path(), &[&first, &second]);
        judge(&[&first, &second], &[&stranger])
    });
    assert_restored(dir.path());
}

/// galoshes unpacks a program of its own, and that can happen for the first time under a block that stands. The name has
/// no extension, as the unpacked one's has none.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn windows_lockdown_lets_out_a_program_that_was_not_there_when_the_block_went_up() {
    let dir = tempfile::tempdir().unwrap();
    let programs = Programs::new();
    let [present, stranger] = ["present.exe", "stranger"].map(|name| programs.install(name));
    wait_for_baseline(dir.path(), &[&present, &stranger]);
    permit_scenario("a later program", dir.path(), SERVER_TLS, &[OTHER_TLS], || {
        let later = programs.path("Later");
        let _ = std::fs::remove_file(&later);
        let _cover = engage(dir.path(), &[&present, &later]);
        programs.install("Later");
        judge(&[&present, &later], &[&stranger])
    });
    assert_restored(dir.path());
}

/// A start under the block of an older release, which names fewer programs.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn windows_lockdown_lets_out_what_a_start_adds_under_a_block_that_stands() {
    let dir = tempfile::tempdir().unwrap();
    let programs = Programs::new();
    let [named, added, stranger] = ["named.exe", "added.exe", "stranger.exe"].map(|name| programs.install(name));
    wait_for_baseline(dir.path(), &[&named, &added, &stranger]);
    permit_scenario(
        "a start under a live cover",
        dir.path(),
        SERVER_TLS,
        &[OTHER_TLS],
        || {
            let _cover = engage(dir.path(), &[&named]);
            judge(&[&named], &[&added, &stranger])?;
            admit_own_traffic(&CoverLock::acquire(dir.path()), Some(&own(&[&named, &added])))
                .expect("admit Hole's own programs");
            judge(&[&named, &added], &[&stranger])
        },
    );
    assert_restored(dir.path());
}
