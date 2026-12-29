//! Privileged-lane proof of whose sockets the standing pf ruleset lets out: a program run as root with Hole's group
//! passes to any address, and root alone or a person does not. Gated like `lockdown_privileged_tests`.
//!
//! Each probe is a program started as the user and group it is about, since pf reads the owner of the socket. A program
//! that is let out probes the same address before and after every one that must be blocked, so an address that is down
//! is never read as a block.
//!
//! COUPLED NAMES: `.config/nextest.toml` puts these tests into `global_net_state` by the prefix
//! `macos_lockdown_lets_out_`.

// These run macOS's own `nc`, `dig` and `id` at absolute paths, as another user; production starts none of them.
#![allow(clippy::disallowed_methods)]

use super::cover_oracle::held_covers;
use super::permit_scenario::permit_scenario;
use super::platform::macos_tests::{programs_of, rules_besides_the_permit};
use super::*;
use crate::engine::emit::build_udp_packet;
use crate::test_utils::Capture;
use crate::{GLOBAL_NET_STATE, TUN};
use hole_test_observability::egress::{self, Failure};
use socket2::{Domain, Protocol, Socket, Type};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

/// Any group works for pf, which matches the number. No account of a runner is in this one.
const HOLE_GID: u32 = 4286;
const NOBODY: u32 = libc::uid_t::MAX - 1;

const SERVER: &str = "1.1.1.1";
const SERVER_TLS: &str = "1.1.1.1:443";
/// An address no permit names. It answers TCP and DNS over UDP.
const OTHER: &str = "8.8.8.8";
const OTHER_TLS: &str = "8.8.8.8:443";

/// Whose program a probe is, as its effective user and group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Identity {
    uid: u32,
    gid: u32,
}

const HOLES_OWN: Identity = Identity { uid: 0, gid: HOLE_GID };
const ROOT_ALONE: Identity = Identity { uid: 0, gid: 0 };
const PERSON_IN_THE_GROUP: Identity = Identity {
    uid: NOBODY,
    gid: HOLE_GID,
};
const PERSON: Identity = Identity {
    uid: NOBODY,
    gid: NOBODY,
};
const STRANGERS: [Identity; 3] = [ROOT_ALONE, PERSON_IN_THE_GROUP, PERSON];

impl Identity {
    /// `program`, started as this user and group.
    ///
    /// Not `CommandExt::uid`: it empties the group list after it sets the group, and on macOS the first group of that
    /// list is the effective one, so the program would run as `wheel`.
    fn command(self, program: &str) -> Command {
        let mut command = Command::new(program);
        // SAFETY: the closure makes async-signal-safe system calls only.
        unsafe {
            command.pre_exec(move || {
                if libc::setgroups(1, &self.gid) == 0 && libc::setgid(self.gid) == 0 && libc::setuid(self.uid) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
        command
    }

    fn answers(self, program: &str, args: &[&str]) -> bool {
        self.command(program)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap_or_else(|e| panic!("HARNESS: {program} as {self:?} (this test needs root): {e}"))
            .success()
    }

    fn id(self, flag: &str) -> String {
        let out = self.command("/usr/bin/id").arg(flag).output().expect("HARNESS: id");
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    /// The harness's own guard: a program that ran as somebody else would prove nothing.
    fn assert_taken(self) {
        assert_eq!(
            (self.id("-u"), self.id("-g")),
            (self.uid.to_string(), self.gid.to_string()),
            "HARNESS: a program does not run as {self:?}"
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    Tcp,
    Udp,
}

/// Whether `ip` answers a program of `who`. The bounds are those of a remote host that never answers.
fn reaches(who: Identity, transport: Transport, ip: &str) -> bool {
    match transport {
        Transport::Tcp => who.answers("/usr/bin/nc", &["-n", "-z", "-G", "3", "-w", "3", ip, "443"]),
        Transport::Udp => who.answers(
            "/usr/bin/dig",
            &["+time=2", "+tries=3", &format!("@{ip}"), "example.com", "A"],
        ),
    }
}

/// `let_out` reaches [`OTHER`] around each of `blocked`, which do not.
fn judge(let_out: Identity, blocked: &[Identity], transport: Transport) -> Result<(), Failure> {
    let mut vouches = vec![egress::probe(SERVER_TLS).is_ok()];
    let mut own = vec![reaches(let_out, transport, OTHER)];
    for &who in blocked {
        if reaches(who, transport, OTHER) {
            return Err(Failure::Defect(format!(
                "{who:?} got out over {transport:?} to {OTHER}, which no permit names"
            )));
        }
        own.push(reaches(let_out, transport, OTHER));
    }
    vouches.push(egress::probe(SERVER_TLS).is_ok());
    if own.iter().all(|answered| *answered) {
        return Ok(());
    }
    Err(Failure::Failed {
        why: format!(
            "{let_out:?} over {transport:?} to {OTHER}: {own:?}, with the server's permit reading {vouches:?}"
        ),
        targets: if vouches.iter().all(|answered| *answered) {
            vec![OTHER_TLS.to_owned()]
        } else {
            Vec::new()
        },
    })
}

/// The hosts answer, every identity can run both probes, and no cover is held.
fn wait_for_baseline(state_dir: &Path) {
    egress::wait_for_egress("pre-cover baseline", &[SERVER_TLS, OTHER_TLS], &|| {
        held_covers(state_dir)
    });
    for who in [HOLES_OWN].into_iter().chain(STRANGERS) {
        who.assert_taken();
        for transport in [Transport::Tcp, Transport::Udp] {
            assert!(
                reaches(who, transport, OTHER),
                "HARNESS: with no cover, {OTHER} does not answer {who:?} over {transport:?}"
            );
        }
    }
}

fn assert_restored(state_dir: &Path) {
    egress::assert_egress_restored("the release", &[OTHER_TLS], SERVER_TLS, &|| held_covers(state_dir));
}

fn engage(state_dir: &Path, own: Option<&OwnPrograms>) -> Cover {
    engage_lockdown(
        &CoverLock::acquire(state_dir),
        SERVER.parse().unwrap(),
        "utun-absent",
        &SystemLuidResolver,
        own,
        None,
    )
    .expect("engage the real pf lockdown cover")
}

#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn macos_lockdown_lets_out_holes_own_programs_and_no_one_else() {
    let dir = tempfile::tempdir().unwrap();
    wait_for_baseline(dir.path());
    permit_scenario("own programs", dir.path(), SERVER_TLS, &[OTHER_TLS], || {
        let _cover = engage(dir.path(), Some(&programs_of(HOLE_GID)));
        judge(HOLES_OWN, &STRANGERS, Transport::Tcp)?;
        judge(HOLES_OWN, &STRANGERS, Transport::Udp)
    });
    assert_restored(dir.path());
}

/// A bridge with no plugin sends UDP to the server. The group plays no part: the permit is by address.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn macos_lockdown_lets_out_udp_to_the_server_and_no_other_udp() {
    let dir = tempfile::tempdir().unwrap();
    wait_for_baseline(dir.path());
    permit_scenario("UDP to the server", dir.path(), SERVER_TLS, &[OTHER_TLS], || {
        let _cover = engage(dir.path(), None);
        let to_server = || reaches(ROOT_ALONE, Transport::Udp, SERVER);
        let before = to_server();
        if reaches(ROOT_ALONE, Transport::Udp, OTHER) {
            return Err(Failure::Defect(format!(
                "UDP to {OTHER} got out, which no permit names"
            )));
        }
        let after = to_server();
        if before && after {
            return Ok(());
        }
        Err(Failure::Failed {
            why: format!("UDP to the server: {before} before and {after} after the blocked probe"),
            targets: vec![SERVER_TLS.to_owned()],
        })
    });
    assert_restored(dir.path());
}

/// The filter rules in force, as pf lists them.
fn rules_listed() -> Vec<String> {
    let rules = platform::rules_in_force().expect("HARNESS: pfctl must list the rules");
    rules.filter.lines().map(str::to_owned).collect()
}

fn sorted(mut rules: Vec<String>) -> Vec<String> {
    rules.sort();
    rules
}

/// An admission over a cover that names no program, as an older release leaves it. pf must take its own listing back:
/// every rule stays, the server's and the TUN's permits with them, and the block still holds for everybody else. The
/// second admission is a later start's, and the third one's group was made anew.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn macos_lockdown_lets_out_a_start_under_a_cover_that_is_already_live() {
    let dir = tempfile::tempdir().unwrap();
    wait_for_baseline(dir.path());
    permit_scenario(
        "a start under a live cover",
        dir.path(),
        SERVER_TLS,
        &[OTHER_TLS],
        || {
            let admit = |gid| {
                admit_own_traffic(&CoverLock::acquire(dir.path()), Some(&programs_of(gid)))
                    .expect("admit Hole's own programs");
                rules_listed()
            };
            let cover = engage(dir.path(), None);
            let before = rules_listed();
            for permit in [SERVER, "utun-absent"] {
                assert!(
                    before.iter().any(|rule| rule.contains(permit)),
                    "guard: the cover has a permit for {permit}: {before:#?}"
                );
            }
            if reaches(HOLES_OWN, Transport::Tcp, OTHER) {
                return Err(Failure::Defect(format!(
                    "with no group in the ruleset, {HOLES_OWN:?} got out to {OTHER}"
                )));
            }

            let first = admit(HOLE_GID);
            assert_eq!(
                rules_besides_the_permit(&first, HOLE_GID),
                sorted(before),
                "the rules in force stay as they were"
            );
            assert_eq!(admit(HOLE_GID), first, "a later start adds nothing");
            assert_eq!(
                lockdown_cover_presence(dir.path()),
                crate::routing::CoverPresence::Live,
                "the admission must keep the cover"
            );
            judge(HOLES_OWN, &STRANGERS, Transport::Tcp)?;
            judge(HOLES_OWN, &STRANGERS, Transport::Udp)?;

            let other_gid = admit(HOLE_GID + 1);
            assert_eq!(
                rules_besides_the_permit(&other_gid, HOLE_GID + 1),
                sorted(first),
                "a new group's permit is added to the old one's"
            );
            // The guard still owns the cover: the admissions made no second one.
            drop(cover);
            Ok(())
        },
    );
    assert_restored(dir.path());
}

/// Nothing to bring up to date: a start with no cover in force must not leave the host blocked.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn macos_lockdown_lets_out_everyone_where_a_start_found_no_cover() {
    let dir = tempfile::tempdir().unwrap();
    wait_for_baseline(dir.path());
    admit_own_traffic(&CoverLock::acquire(dir.path()), Some(&programs_of(HOLE_GID))).unwrap();
    assert_restored(dir.path());
}

/// The MF flag of an IPv4 header.
const MORE_FRAGMENTS: u16 = 0x2000;

/// Sends the first fragment of a UDP datagram from this process to [`OTHER`], with `payload` in it. The rest never comes.
fn send_fragment(payload: &[u8; 16]) {
    let to = std::net::SocketAddrV4::new(OTHER.parse().unwrap(), 9);
    // The kernel fills in an unspecified source.
    let mut packet = build_udp_packet("0.0.0.0:4286".parse().unwrap(), to.into(), payload);
    // `ip(4)`: these two are in host byte order.
    let len = packet.len() as u16;
    packet[2..4].copy_from_slice(&len.to_ne_bytes());
    packet[6..8].copy_from_slice(&MORE_FRAGMENTS.to_ne_bytes());

    let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(libc::IPPROTO_RAW)))
        .expect("HARNESS: a raw socket (this test needs root)");
    let on: libc::c_int = 1;
    // SAFETY: the option value is a live `c_int` of the size given.
    let set = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_HDRINCL,
            (&raw const on).cast(),
            size_of_val(&on) as libc::socklen_t,
        )
    };
    assert_eq!(set, 0, "HARNESS: IP_HDRINCL: {}", std::io::Error::last_os_error());
    // The answer does not say whether pf dropped it.
    let _ = socket.send_to(&packet, &to.into());
}

/// pf does not ask whose socket sent a fragment. The one that leaves after the release is of the same flow as the one sent
/// under the cover, so once it is captured the earlier one would have been.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn macos_lockdown_lets_out_no_fragment_of_a_stranger() {
    let dir = tempfile::tempdir().unwrap();
    wait_for_baseline(dir.path());
    // SAFETY: takes no pointer and cannot fail.
    let own_gid = unsafe { libc::getegid() };
    assert_ne!(own_gid, HOLE_GID, "HARNESS: this process is no stranger");
    let interface = crate::gateway::get_default_gateway_info()
        .expect("HARNESS: the default gateway")
        .interface_name;
    permit_scenario("fragments", dir.path(), SERVER_TLS, &[OTHER_TLS], || {
        for admitted in [false, true] {
            let mut capture = Capture::start(&interface, "udp");
            let [before, under_the_cover, after] = rand::random::<[[u8; 16]; 3]>();
            send_fragment(&before);
            capture
                .wait_for(&before)
                .expect("HARNESS: with no cover, the fragment must leave");

            let cover = engage(dir.path(), (!admitted).then_some(&programs_of(HOLE_GID)));
            if admitted {
                admit_own_traffic(&CoverLock::acquire(dir.path()), Some(&programs_of(HOLE_GID)))
                    .expect("admit Hole's own programs");
            }
            assert!(
                rules_listed().iter().any(|rule| rule.contains("hole-programs-4286")),
                "guard: the cover permits Hole's own programs"
            );
            send_fragment(&under_the_cover);
            drop(cover);

            send_fragment(&after);
            capture
                .wait_for(&after)
                .expect("HARNESS: after the release, the fragment must leave");
            if capture.has(&under_the_cover) {
                return Err(Failure::Defect(format!(
                    "a UDP fragment that is not Hole's got out to {OTHER} (permit added to a live cover: {admitted})"
                )));
            }
        }
        Ok(())
    });
    assert_restored(dir.path());
}
