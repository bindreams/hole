//! One app per session.
//!
//! The names below are files in the account's app folder ([`hole_common::paths::default_app_dir`]), one set per
//! [`Scope`]. The socket is bound and dialled by its bare name from inside the folder, so the folder's path never meets
//! the `sun_path` limit.
//!
//! A launch takes the gate (`launch.lock`), then tries the instance lock (`instance.lock`), which the running app (the
//! owner) holds until its process ends. If it gets it, it frees the socket name (only the lock holder ever removes a
//! stale socket), binds and listens on `instance.sock`, and only then drops the gate. Otherwise it forwards its argv
//! there and waits for a one-byte ack, which the owner writes after its callback took the launch (an owner that is
//! going declines it or ends, and writes none). Because the owner listens before it drops the gate and keeps the
//! listener until its process ends, a forward that fails or is declined means the owner is gone or going: the launch,
//! still holding the gate, blocks on the instance lock and becomes the owner. That holds for an owner that stopped
//! listening early too: later launches wait, by design, until it exits. No wait here is bounded by time.
//!
//! The message is each argument followed by `\0`. A message cut short gets no ack and no callback.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use file_lock::Exclusive;
use hole_bridge::socket::{Address, BlockingListener, BlockingStream};

mod intake;
pub use intake::{Handoff, LaunchIntake, LaunchKind, ReopenStep, StartedHandoff};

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
    /// owner that is going finishes.
    ///
    /// The claim works with the folder as the process's working directory and sets the old one back before it
    /// returns. The working directory is shared by every thread: call this before the process starts any other.
    pub fn claim(&self, argv: &[String]) -> Claim {
        let previous = std::env::current_dir();
        let mut forward_failed = None;
        let outcome = match try_claim(self, argv, &mut forward_failed) {
            Ok(Some(instance)) => ClaimOutcome::Owner(instance),
            Ok(None) => ClaimOutcome::Forwarded,
            Err(e) => ClaimOutcome::Unguarded(e),
        };
        Claim {
            outcome,
            forward_failed,
            cwd_not_restored: previous.and_then(std::env::set_current_dir).err(),
        }
    }
}

/// A claim's outcome, and what went wrong on the way to it. Claims run before logging starts: the caller logs the
/// errors.
pub struct Claim {
    pub outcome: ClaimOutcome,
    /// Why the argv did not reach the running app. The launch then waited for that app to exit, as it does when the app
    /// declines, which is no error.
    pub forward_failed: Option<io::Error>,
    /// Why the working directory could not be set back; the outcome stands either way.
    pub cwd_not_restored: Option<io::Error>,
}

impl Claim {
    /// The claim of a launch that could not even name its folder.
    pub fn unguarded(error: io::Error) -> Self {
        Self {
            outcome: ClaimOutcome::Unguarded(error),
            forward_failed: None,
            cwd_not_restored: None,
        }
    }
}

/// How a launch's claim on its account's app folder went.
pub enum ClaimOutcome {
    /// This launch is the app. Call [`Instance::serve`] once the app can take forwards.
    Owner(Instance),
    /// A running app took this launch's argv; this process exits.
    Forwarded,
    /// The folder could not be used; the launch runs without a single-instance guarantee.
    Unguarded(io::Error),
}

/// What the running app did with a forwarded launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forward {
    /// The launch is acknowledged.
    Taken,
    /// The app is going and cannot take the launch: no ack, so the launch waits for the app's exit and becomes the
    /// next app.
    Declined,
}

/// The running app's hold on its folder: the instance lock and the listener.
pub struct Instance {
    lock: Exclusive,
    listener: BlockingListener,
}

/// `None` if the running app took the launch.
fn try_claim(
    folder: &AppFolder,
    argv: &[String],
    forward_failed: &mut Option<io::Error>,
) -> io::Result<Option<Instance>> {
    let _gate = Exclusive::acquire(&folder.path(GATE), None)?; // makes the folder
    std::env::set_current_dir(&folder.dir)?;
    let address = Address::new(Path::new(&folder.scope.name(SOCKET)))?;
    let lock = match Exclusive::try_acquire(&folder.path(LOCK), None)? {
        Some(lock) => lock,
        None => {
            match forward(&address, argv) {
                Ok(Forward::Taken) => return Ok(None),
                Ok(Forward::Declined) => {}
                Err(e) => *forward_failed = Some(e),
            }
            Exclusive::acquire(&folder.path(LOCK), None)?
        }
    };
    let listener = address.bind()?;
    Ok(Some(Instance { lock, listener }))
}

/// The owner's answer to `argv`: a connection closed in place of the ack is a decline. On Windows, a connection closed
/// by the owner's process ending reads as a reset.
fn forward(address: &Address, argv: &[String]) -> io::Result<Forward> {
    let mut conn = address.connect()?;
    conn.write_all(&encode(argv))?;
    conn.shutdown_write()?;
    let mut answer = [0u8; 1];
    match (conn.read(&mut answer), answer) {
        (Ok(0), _) => Ok(Forward::Declined),
        (Err(e), _) if e.kind() == io::ErrorKind::ConnectionReset => Ok(Forward::Declined),
        (Err(e), _) => Err(e),
        (Ok(_), [ACK]) => Ok(Forward::Taken),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the running app's answer is not an ack",
        )),
    }
}

impl Instance {
    /// Serves later launches for the rest of the process on a thread of its own: `on_forward` gets each one's argv,
    /// and the launch gets its ack if it answers [`Forward::Taken`]. Launches are answered one at a time, so
    /// `on_forward` may wait for nothing but a version handoff and the end of this process, as [`LaunchIntake::admit`]
    /// does.
    pub fn serve(self, on_forward: impl Fn(Vec<String>) -> Forward + Send + 'static) {
        self.serve_from(BlockingListener::accept, on_forward)
    }

    /// [`serve`](Self::serve) with the listener's `accept` handed in.
    fn serve_from(
        self,
        mut accept: impl FnMut(&BlockingListener) -> io::Result<BlockingStream> + Send + 'static,
        on_forward: impl Fn(Vec<String>) -> Forward + Send + 'static,
    ) {
        let Instance { lock, listener } = self;
        // Held until the process ends, however the thread does: without a listener a launch waits for the lock.
        std::mem::forget(lock);
        std::thread::Builder::new()
            .name("single-instance".into())
            .spawn(move || {
                loop {
                    match accept(&listener) {
                        Ok(conn) => receive(conn, &on_forward),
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
                // A forward now fails, and its launch waits for the lock.
                drop(listener);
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

/// Takes one launch's message and answers it.
///
/// A peer that neither ends its message nor closes holds up every later launch, with no time limit. The peer is trusted
/// not to: the socket is in the account's own folder.
fn receive(mut conn: BlockingStream, on_forward: &impl Fn(Vec<String>) -> Forward) {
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
