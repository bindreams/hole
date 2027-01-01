//! `tcpdump` on one interface, for a test that has to see what left the machine. An outgoing packet that pf drops never
//! gets to the capture: xnu's `ip_output` asks pf before it hands the packet to the interface.

#![allow(clippy::disallowed_methods)] // attended test: a tool production never starts

use std::io::{BufRead, BufReader, Read};
use std::process::{Child, ChildStderr, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

/// The external-event exception: the kernel may never send the packet out of the interface.
const CAPTURE_BOUND: Duration = Duration::from_secs(10);

pub struct Capture {
    tcpdump: Child,
    stderr: BufReader<ChildStderr>,
    chunks: Receiver<Vec<u8>>,
    captured: Vec<u8>,
}

impl Capture {
    /// Captures what `filter` (`pcap-filter(7)`) matches on `interface`, from the return on.
    pub fn start(interface: &str, filter: &str) -> Self {
        let mut tcpdump = Command::new("/usr/sbin/tcpdump")
            .args(["-i", interface, "-n", "-U", "-w", "-", filter])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("HARNESS: tcpdump is the measurement apparatus and must be present");
        let mut stderr = BufReader::new(tcpdump.stderr.take().expect("piped"));
        let mut stdout = tcpdump.stdout.take().expect("piped");
        let (chunks_tx, chunks) = std::sync::mpsc::channel::<Vec<u8>>();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = stdout.read(&mut buf) {
                if chunks_tx.send(buf[..n].to_vec()).is_err() {
                    return;
                }
            }
        });
        // It is capturing once it says it listens; it says nothing more before exiting on failure.
        let mut line = String::new();
        while !line.contains("listening on") {
            line.clear();
            let read = stderr.read_line(&mut line).expect("HARNESS: read tcpdump's stderr");
            assert_ne!(read, 0, "HARNESS: tcpdump exited before listening");
        }
        Self {
            tcpdump,
            stderr,
            chunks,
            captured: Vec::new(),
        }
    }

    /// Whether a packet with `payload` is among those read by the last [`wait_for`](Self::wait_for).
    pub fn has(&self, payload: &[u8]) -> bool {
        self.captured.windows(payload.len()).any(|bytes| bytes == payload)
    }

    /// Reads the capture until a packet with `payload` is in it.
    pub fn wait_for(&mut self, payload: &[u8]) -> Result<(), String> {
        while !self.has(payload) {
            match self.chunks.recv_timeout(CAPTURE_BOUND) {
                Ok(chunk) => self.captured.extend_from_slice(&chunk),
                Err(RecvTimeoutError::Timeout) => {
                    return Err(format!("tcpdump did not see it within {CAPTURE_BOUND:?}"))
                }
                Err(RecvTimeoutError::Disconnected) => {
                    // Ends the wait below if it was only its stdout that failed.
                    let _ = self.tcpdump.kill();
                    let status = self.tcpdump.wait().expect("HARNESS: reap tcpdump");
                    let mut said = String::new();
                    let read = self.stderr.read_to_string(&mut said);
                    return Err(format!("tcpdump's output ended: {status}; stderr ({read:?}): {said:?}"));
                }
            }
        }
        Ok(())
    }
}

/// Stops `tcpdump` on every exit path.
impl Drop for Capture {
    fn drop(&mut self) {
        let _ = self.tcpdump.kill();
        let _ = self.tcpdump.wait();
    }
}
