//! One app per session.
//!
//! The account's app folder ([`hole_common::paths::default_app_dir`]) holds three names per [`Scope`]:
//!
//! - `instance.lock`, held by the running app (the owner) for its whole life;
//! - `launch.lock`, the launch gate: every launch holds it while it decides;
//! - `instance.sock`, where the owner listens for later launches' argv.
//!
//! The socket is bound and dialled by its bare name from inside the folder, so the folder's path never meets the
//! `sun_path` limit.
//!
//! A launch takes the gate, then tries the instance lock. If it gets it, it frees the socket name (only the lock
//! holder ever removes a stale socket), binds and listens, and only then drops the gate. Otherwise it forwards its
//! argv and waits for a one-byte ack, which the owner writes after its callback took the launch (an owner that is
//! exiting declines it, and writes none). Because the owner listens before it drops the gate and keeps the listener
//! until its process ends, a forward that fails or goes unacknowledged means the owner is gone or going: the launch, still holding the gate, blocks on the instance lock
//! and becomes the owner. No wait here is bounded by time.
//!
//! The message is each argument followed by `\0`. A message cut short gets no ack and no callback.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use file_lock::Exclusive;
use hole_bridge::socket::Address;

#[cfg_attr(target_os = "windows", path = "single_instance/windows.rs")]
#[cfg_attr(target_os = "macos", path = "single_instance/macos.rs")]
mod platform;

const LOCK: Name = Name("instance", "lock");
const GATE: Name = Name("launch", "lock");
const SOCKET: Name = Name("instance", "sock");
const ACK: u8 = 1;

/// Who one app serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Every session of the account.
    Account,
    /// One login session, by its id.
    Session(u32),
}

/// A file name's stem and extension, before the scope is added.
#[derive(Clone, Copy)]
struct Name(&'static str, &'static str);

impl Scope {
    fn name(self, Name(stem, ext): Name) -> String {
        match self {
            Scope::Account => format!("{stem}.{ext}"),
            Scope::Session(id) => format!("{stem}-{id}.{ext}"),
        }
    }
}

/// One scope's names in an account's app folder.
pub struct AppFolder {
    dir: PathBuf,
    scope: Scope,
}

impl AppFolder {
    pub fn new(dir: PathBuf, scope: Scope) -> Self {
        Self { dir, scope }
    }

    /// This process's folder: the account's app folder, in the scope the platform gives one app.
    pub fn current() -> io::Result<Self> {
        Ok(Self::new(
            hole_common::paths::default_app_dir(),
            platform::current_scope()?,
        ))
    }

    fn path(&self, name: Name) -> PathBuf {
        self.dir.join(self.scope.name(name))
    }

    /// Claims the folder for this launch, whose argv is `argv`. Blocks while another launch decides, and while an
    /// owner that is exiting finishes.
    ///
    /// The claim works with the folder as the process's working directory and sets the old one back before it
    /// returns. The working directory is shared by every thread: call this before the process starts any other.
    pub fn claim(&self, argv: &[String]) -> Claim {
        let previous = std::env::current_dir();
        let outcome = match try_claim(self, argv) {
            Ok(Some(instance)) => ClaimOutcome::Owner(instance),
            Ok(None) => ClaimOutcome::Forwarded,
            Err(e) => ClaimOutcome::Unguarded(e),
        };
        Claim {
            outcome,
            cwd_not_restored: previous.and_then(std::env::set_current_dir).err(),
        }
    }

    /// Holds the launch gate without waiting: until it is dropped, no launch decides. A predecessor holds it across a
    /// version handoff so that a launch in between waits for the successor instead of forwarding to a copy about to
    /// exit. `Ok(None)` means a launch holds the gate now. That launch may be blocked on the instance lock of the
    /// caller's own process, so the caller must not wait for it.
    pub fn hold_launches(&self) -> io::Result<Option<Exclusive>> {
        Exclusive::try_acquire(&self.path(GATE), None)
    }
}

/// A claim's outcome, and whether the working directory it borrowed was given back.
pub struct Claim {
    pub outcome: ClaimOutcome,
    /// The claim works inside the folder and then returns to the working directory it started in; this is why it
    /// could not. The outcome stands either way.
    pub cwd_not_restored: Option<io::Error>,
}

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

/// What the running app did with a forwarded launch.
pub enum Forward {
    /// The app took the launch: it is acknowledged and its process exits.
    Taken,
    /// The app is going and cannot take the launch: no ack, so the launch waits for the app's exit and becomes the
    /// next app.
    Declined,
}

/// The running app's hold on its folder: the instance lock and the listener.
pub struct Instance {
    lock: Exclusive,
    listener: socket2::Socket,
}

fn try_claim(folder: &AppFolder, argv: &[String]) -> io::Result<Option<Instance>> {
    let _gate = Exclusive::acquire(&folder.path(GATE), None)?; // makes the folder
    std::env::set_current_dir(&folder.dir)?;
    let address = Address::new(Path::new(&folder.scope.name(SOCKET)))?;
    let lock = match Exclusive::try_acquire(&folder.path(LOCK), None)? {
        Some(lock) => lock,
        None => {
            if forward(&address, argv) {
                return Ok(None);
            }
            Exclusive::acquire(&folder.path(LOCK), None)?
        }
    };
    let listener = address.bind()?;
    Ok(Some(Instance { lock, listener }))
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
    /// and the launch gets its ack if it answers [`Forward::Taken`]. `on_forward` must not block.
    pub fn serve(self, on_forward: impl Fn(Vec<String>) -> Forward + Send + 'static) {
        std::thread::Builder::new()
            .name("single-instance".into())
            .spawn(move || {
                // Both fields move into the thread: a closure that named only the listener would drop the lock.
                let Instance { lock, listener } = self;
                loop {
                    match listener.accept() {
                        Ok((conn, _)) => receive(conn, &on_forward),
                        Err(e) if accept_error_is_transient(e.kind()) => {
                            tracing::warn!(error = &e as &dyn std::error::Error, "single-instance: accept failed")
                        }
                        Err(e) => {
                            tracing::error!(
                                error = &e as &dyn std::error::Error,
                                "single-instance: accept failed; later launches wait until this app exits"
                            );
                            break;
                        }
                    }
                }
                // A forward now fails, and its launch waits for the lock: held until the process ends.
                drop(listener);
                std::mem::forget(lock);
            })
            .expect("spawning the single-instance thread");
    }
}

/// Whether an accept that failed with `kind` failed for that one connection, so the next accept can succeed.
fn accept_error_is_transient(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
    )
}

fn receive(mut conn: socket2::Socket, on_forward: &impl Fn(Vec<String>) -> Forward) {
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
    if let Forward::Declined = on_forward(decode(&message)) {
        return;
    }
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
