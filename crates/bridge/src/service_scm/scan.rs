//! A scan for the processes a wait is for: those on the host that carry a
//! service's token, or those using an image's file ([`ProcessEnumerator`]).
//!
//! The SCM's state says nothing about a process once the service is STOPPED
//! (its id is never valid), so "no process is left" is concluded from the
//! processes themselves: every live process the enumerator lists and opens as
//! wanted (for a service, every one whose token carries the service SID,
//! descendants included), other than the calling one.
//!
//! The listing is a snapshot, and a process can start another after it. So a
//! wait ends only on a scan that found nothing alive and lost no listed
//! process: one that is gone or exited by its probe may have started a child
//! the listing does not show, and the next scan, listed after its exit, does
//! ([`ScanFinding`]).
//!
//! That rescan has to end. A listed process that is gone or exited by its probe
//! is vanished only if the next listing no longer names it; named again and
//! still unprobeable, it is not one the scan is for, as a denied probe is not
//! under [`Basis::Scanned`](super::hold::Basis), and no reason for another
//! pass. "It" is the process, not its id: the OS hands an id
//! to a new process, which the listing tells by its creation time.

use std::io;

use tracing::warn;

use super::hold::Opened;

/// A process as a listing names it: the id the OS reuses, and the creation time
/// that tells a new holder of the id from the old one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListedProcess {
    pub pid: u32,
    /// The creation `FILETIME`, 100 ns ticks since 1601.
    pub created: u64,
}

/// A process the scan could not decide ([`Verdict::Undetermined`](super::hold::Verdict)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Undetermined {
    pub pid: u32,
    /// The Win32 code the probe failed with, if it carried one.
    pub code: Option<u32>,
}

/// What a scan found.
pub struct ScanResult<P> {
    /// The live processes the scan is for, each with its id.
    pub alive: Vec<(u32, P)>,
    /// The processes whose exit has begun and that could not be told any more,
    /// each with its id.
    pub exiting: Vec<(u32, P)>,
    /// The processes the probe failed on in a way no table row decides.
    pub undetermined: Vec<Undetermined>,
    /// The processes the listing named that no process had any more at the
    /// probe, or that had exited by then, and that the previous scan did not
    /// already find so. Each may have started a process after the listing.
    pub vanished: Vec<ListedProcess>,
    /// Every process that was gone or exited by its probe, those the previous
    /// scan already found included: what the next scan is given.
    pub unprobeable: Vec<ListedProcess>,
}

/// What a scan leaves to do, from what it found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanFinding {
    /// No process the scan is for is alive, and every listed one was probed.
    Nothing,
    /// A process the scan is for is alive, or one that can no longer be told is
    /// still exiting: wait for it, then scan again.
    Alive,
    /// A listed process was gone by its probe, or one that refused its end
    /// exited after the listing: scan again.
    Vanished,
}

impl ScanFinding {
    /// Whether a wait that rests on this scan is over. The one place that says
    /// so: a wait never concludes "nothing is left" from anything but a scan
    /// of its own that found nothing.
    pub fn ends_the_wait(self) -> bool {
        match self {
            ScanFinding::Nothing => true,
            ScanFinding::Alive => false,
            ScanFinding::Vanished => false,
        }
    }
}

impl<P> ScanResult<P> {
    /// Records `process`, listed and gone or exited by its probe: vanished
    /// unless the previous scan found it so too.
    fn gone_at_probe(&mut self, process: ListedProcess, vanished_before: &[ListedProcess]) {
        self.unprobeable.push(process);
        if !vanished_before.contains(&process) {
            self.vanished.push(process);
        }
    }

    /// What this scan leaves to do. A live process outranks a vanished one:
    /// either way the wait goes on, and the next scan sees both.
    pub fn finding(&self) -> ScanFinding {
        if !self.alive.is_empty() || !self.exiting.is_empty() {
            ScanFinding::Alive
        } else if !self.vanished.is_empty() {
            ScanFinding::Vanished
        } else {
            ScanFinding::Nothing
        }
    }
}

/// The host's processes and the probes on them, behind a seam so the scan is
/// testable without one.
pub trait ProcessEnumerator {
    /// An open process; closes when dropped.
    type Process;
    /// Every process now that the scan may be for (every one on the host, or
    /// every one using a file), every one: a listing that stops early is an
    /// error, never a short list. No id in it may be one that never
    /// opens, or the scan would report it vanished forever. The creation time
    /// is the listing's own, taken with the id.
    fn list(&mut self) -> io::Result<Vec<ListedProcess>>;
    /// The id of the calling process, which a scan never waits on.
    fn this_process(&self) -> u32;
    /// Open the process the listing named and read whether it is one the scan
    /// is for (a service's: its token carries the service SID), resolving a
    /// failure by the table of the basis the enumerator opens on
    /// ([`Basis::verdict`](super::hold::Basis::verdict)). A process that holds the id with another creation time is not
    /// the listed one (the OS reused the id): it is [`Opened::NoSuchProcess`],
    /// whatever its token carries.
    fn open(&mut self, listed: ListedProcess) -> io::Result<Opened<Self::Process>>;
    /// Whether `process` has exited. A state read, never a wait.
    fn has_exited(&mut self, process: &Self::Process) -> io::Result<bool>;
}

/// Open every process `host` lists but the calling one and keep those the scan
/// is for that have not exited, and those that can no longer be told but are
/// still exiting.
///
/// A process that cannot be told is warned of and returned in `undetermined`,
/// never an error of the scan: what it means is the caller's (the service's
/// wait passes over it; the uninstall's pass over an image fails on it once
/// the rest are ended). A listed id that is gone, or a wanted process that has
/// exited, by its probe is reported in `vanished`, unless `vanished_before`
/// (what the previous scan reported) already has that process: listed again
/// and still unprobeable, it is not one the scan is for.
pub fn scan<E: ProcessEnumerator>(
    host: &mut E,
    vanished_before: &[ListedProcess],
) -> io::Result<ScanResult<E::Process>> {
    let this = host.this_process();
    let mut result = ScanResult {
        alive: Vec::new(),
        exiting: Vec::new(),
        undetermined: Vec::new(),
        vanished: Vec::new(),
        unprobeable: Vec::new(),
    };
    for listed in host.list()? {
        let pid = listed.pid;
        if pid == this {
            continue;
        }
        match host.open(listed)? {
            Opened::NoSuchProcess => result.gone_at_probe(listed, vanished_before),
            Opened::NotWanted => {}
            Opened::Wanted(process) => {
                if host.has_exited(&process)? {
                    result.gone_at_probe(listed, vanished_before);
                } else {
                    result.alive.push((pid, process));
                }
            }
            Opened::Exiting(process) => result.exiting.push((pid, process)),
            Opened::Undetermined { code } => {
                warn!(
                    pid,
                    ?code,
                    "a listed process could not be told from those the scan is for: not waited on"
                );
                result.undetermined.push(Undetermined { pid, code });
            }
        }
    }
    Ok(result)
}

#[cfg(test)]
#[path = "scan_tests.rs"]
mod scan_tests;
