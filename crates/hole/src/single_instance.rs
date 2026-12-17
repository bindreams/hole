//! One app per account.
//!
//! The account's app folder ([`hole_common::paths::default_app_dir`]) holds three names:
//!
//! - `instance.lock`, held by the running app (the owner) for its whole life;
//! - `launch.lock`, the launch gate: every launch holds it while it decides;
//! - `instance.sock`, where the owner listens for later launches' argv.
//!
//! A launch takes the gate, then tries the instance lock. If it gets it, it frees the socket name (only the lock
//! holder ever removes a stale socket), binds and listens, and only then drops the gate. Otherwise it forwards its
//! argv and waits for a one-byte ack, which the owner writes after its callback ran. Because the owner listens
//! before it drops the gate and keeps the listener until its process ends, a forward that fails or goes
//! unacknowledged means the owner is gone or going: the launch, still holding the gate, blocks on the instance lock
//! and becomes the owner. No wait here is bounded by time.
//!
//! The message is each argument followed by `\0`. A message cut short gets no ack and no callback.

use std::io::{self, Read, Write};
use std::path::Path;

use file_lock::Exclusive;
use hole_bridge::socket::Address;

const LOCK: &str = "instance.lock";
const GATE: &str = "launch.lock";
const SOCKET: &str = "instance.sock";
const ACK: u8 = 1;

/// How a launch's claim on its account's app folder went.
pub enum ClaimOutcome {
    /// This launch is the app. Call [`Instance::serve`] once the app can take forwards.
    Owner(Instance),
    /// A running app took this launch's argv; this process exits.
    Forwarded,
    /// The folder could not be used; the launch runs without a single-instance guarantee. Not a path in the error:
    /// the caller logs it.
    Unguarded(io::Error),
}

/// The running app's hold on its folder: the instance lock and the listener.
pub struct Instance {
    _lock: Exclusive,
    listener: socket2::Socket,
}

/// Claims the app folder `dir` for this launch, whose argv is `argv`. Blocks while another launch decides, and while
/// an owner that is exiting finishes.
pub fn claim(dir: &Path, argv: &[String]) -> ClaimOutcome {
    match try_claim(dir, argv) {
        Ok(Some(instance)) => ClaimOutcome::Owner(instance),
        Ok(None) => ClaimOutcome::Forwarded,
        Err(e) => ClaimOutcome::Unguarded(e),
    }
}

fn try_claim(dir: &Path, argv: &[String]) -> io::Result<Option<Instance>> {
    // First, so an unusable folder takes no lock that a later launch would wait on.
    let address = Address::new(&dir.join(SOCKET))?;
    let _gate = hold_launches(dir)?;
    let lock = match Exclusive::try_acquire(&dir.join(LOCK), None)? {
        Some(lock) => lock,
        None => {
            if forward(&address, argv) {
                return Ok(None);
            }
            Exclusive::acquire(&dir.join(LOCK), None)?
        }
    };
    let listener = address.bind()?;
    Ok(Some(Instance { _lock: lock, listener }))
}

/// Holds the launch gate of `dir`: until it is dropped, no launch decides. A predecessor holds it across a version
/// handoff so that a launch in between waits for the successor instead of forwarding to a copy about to exit.
pub fn hold_launches(dir: &Path) -> io::Result<Exclusive> {
    Exclusive::acquire(&dir.join(GATE), None)
}

/// Whether the owner acknowledged `argv`. Any failure means the owner is gone or going.
fn forward(address: &Address, argv: &[String]) -> bool {
    let exchange = || -> io::Result<bool> {
        let mut conn = address.connect()?;
        conn.write_all(&encode(argv))?;
        conn.shutdown(std::net::Shutdown::Write)?;
        let mut ack = [0u8; 1];
        let read = conn.read(&mut ack)?;
        Ok(read == 1 && ack[0] == ACK)
    };
    exchange().unwrap_or(false)
}

impl Instance {
    /// Serves later launches for the rest of the process on a thread of its own: `on_forward` gets each one's argv,
    /// then the launch gets its ack. `on_forward` must not block.
    pub fn serve(self, on_forward: impl Fn(Vec<String>) + Send + 'static) {
        std::thread::Builder::new()
            .name("single-instance".into())
            .spawn(move || {
                // The whole of `self`: a closure that named only the listener would drop the lock here.
                let instance = self;
                loop {
                    match instance.listener.accept() {
                        Ok((conn, _)) => receive(conn, &on_forward),
                        Err(e) => {
                            tracing::warn!(error = &e as &dyn std::error::Error, "single-instance: accept failed")
                        }
                    }
                }
            })
            .expect("spawning the single-instance thread");
    }
}

fn receive(mut conn: socket2::Socket, on_forward: &impl Fn(Vec<String>)) {
    let mut message = Vec::new();
    if let Err(e) = conn.read_to_end(&mut message) {
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            "single-instance: reading a launch failed"
        );
        return;
    }
    if message.last() != Some(&0) {
        tracing::warn!("single-instance: a launch's message was cut short");
        return;
    }
    on_forward(decode(&message));
    // A launch that is gone no longer needs the ack.
    let _ = conn.write_all(&[ACK]);
}

fn encode(argv: &[String]) -> Vec<u8> {
    argv.iter().flat_map(|arg| arg.bytes().chain([0])).collect()
}

/// The argv of a complete message (one that ends in `\0`).
fn decode(message: &[u8]) -> Vec<String> {
    debug_assert_eq!(message.last(), Some(&0));
    message[..message.len() - 1]
        .split(|&b| b == 0)
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect()
}

#[cfg(test)]
#[path = "single_instance_tests.rs"]
mod single_instance_tests;
