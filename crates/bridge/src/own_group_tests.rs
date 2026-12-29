// `CancellationToken::new` is the test harness's root signal here (clippy.toml's "Bridge cancellation contract" carve-out).
#![allow(clippy::disallowed_methods)]

use super::*;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::Poll;

use tun_engine::routing::failclosed::CoverLock;

/// The place of a bridge that found no group at its start, and whose every later lookup ends when the test says so.
pub(crate) struct HeldLookup {
    pub(crate) own_group: OwnGroup,
    /// One message for each lookup that begins: whether its thread held the state folder's cover lock. Such a lookup is
    /// not held, and finds no group.
    pub(crate) begun: tokio::sync::mpsc::UnboundedReceiver<bool>,
    /// Each message ends one held lookup, with the group it finds. Dropped, it ends all of them with none.
    pub(crate) end: std::sync::mpsc::Sender<Option<u32>>,
}

impl HeldLookup {
    pub(crate) fn new(state_dir: &std::path::Path) -> Self {
        let (begun_tx, begun) = tokio::sync::mpsc::unbounded_channel();
        let (end, ended) = std::sync::mpsc::channel();
        let ended = Mutex::new(ended);
        let at_start = AtomicBool::new(true);
        let state_dir = state_dir.to_owned();
        let own_group = OwnGroup::taken_by(move || {
            if at_start.swap(false, Ordering::SeqCst) {
                return TakeOutcome::Missing;
            }
            // `acquire` panics on a thread that holds the lock already.
            let under_lock = std::panic::catch_unwind(|| drop(CoverLock::acquire(&state_dir))).is_err();
            let _ = begun_tx.send(under_lock);
            if under_lock {
                return TakeOutcome::Missing;
            }
            let found = ended.lock().unwrap().recv().ok().flatten();
            found.map_or(TakeOutcome::Missing, TakeOutcome::Taken)
        });
        Self { own_group, begun, end }
    }
}

fn poll_once<F: Future>(future: std::pin::Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
}

/// What [`take_with`] answers, and the group it set.
fn taken(is_root: bool, group: io::Result<Option<u32>>, set: io::Result<()>) -> (TakeOutcome, Option<u32>) {
    let mut asked = None;
    let own = take_with(
        is_root,
        || group,
        |gid| {
            asked = Some(gid);
            set
        },
    );
    (own, asked)
}

fn refused() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

#[skuld::test]
fn root_takes_the_group_and_answers_the_id_it_took() {
    let (own, set) = taken(true, Ok(Some(501)), Ok(()));
    assert!(matches!(own, TakeOutcome::Taken(501)), "{own:?}");
    assert_eq!((own.gid(), set), (Some(501), Some(501)));
}

/// The ruleset must not name a group the process does not have: its permit would then let out others only.
#[skuld::test]
fn a_bridge_that_did_not_take_the_group_has_no_id() {
    let (own, set) = taken(false, Ok(Some(501)), Ok(()));
    assert!(matches!(own, TakeOutcome::NotRoot), "{own:?}");
    assert_eq!((own.gid(), set), (None, None));

    let (own, set) = taken(true, Ok(None), Ok(()));
    assert!(matches!(own, TakeOutcome::Missing), "{own:?}");
    assert_eq!((own.gid(), set), (None, None));

    let (own, set) = taken(true, Err(refused()), Ok(()));
    assert!(matches!(own, TakeOutcome::Failed(_)), "{own:?}");
    assert_eq!((own.gid(), set), (None, None));

    let (own, set) = taken(true, Ok(Some(501)), Err(refused()));
    assert!(matches!(own, TakeOutcome::Failed(_)), "{own:?}");
    assert_eq!((own.gid(), set), (None, Some(501)));
}

/// `hole bridge grant-access` can make the group while the bridge runs. A process that has the group sets it no more.
#[skuld::test]
async fn a_group_made_after_the_start_is_taken_when_it_is_next_asked_for() {
    let made = Arc::new(AtomicBool::new(false));
    let sets = Arc::new(AtomicU32::new(0));
    let own = OwnGroup::taken_by({
        let (made, sets) = (Arc::clone(&made), Arc::clone(&sets));
        move || {
            take_with(
                true,
                || Ok(made.load(Ordering::SeqCst).then_some(501)),
                |_| {
                    sets.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
            )
        }
    });
    let never = CancellationToken::new();
    own.ask(&never).await.unwrap();
    assert_eq!(own.gid(), None, "guard: there is no group yet");

    made.store(true, Ordering::SeqCst);
    assert_eq!(own.gid(), None, "the group is taken only when it is asked for");
    own.ask(&never).await.unwrap();
    own.ask(&never).await.unwrap();

    assert_eq!(own.gid(), Some(501));
    assert_eq!(sets.load(Ordering::SeqCst), 1);
}

/// Each lookup that does not return keeps a thread of the pool on which an Unblock runs, too.
#[skuld::test]
async fn those_who_ask_during_a_lookup_start_no_other_and_can_stop_waiting() {
    let dir = tempfile::tempdir().unwrap();
    let mut lookup = HeldLookup::new(dir.path());
    let own = lookup.own_group.clone();
    let cancel = CancellationToken::new();
    let mut first = Box::pin(own.ask(&cancel));
    let mut second = Box::pin(own.ask(&cancel));
    assert!(poll_once(first.as_mut()).is_pending());
    assert!(poll_once(second.as_mut()).is_pending());

    cancel.cancel();
    assert!(matches!(
        poll_once(first.as_mut()),
        Poll::Ready(Err(ProxyError::Cancelled))
    ));
    assert!(matches!(
        poll_once(second.as_mut()),
        Poll::Ready(Err(ProxyError::Cancelled))
    ));

    // The lookup goes on, and the next to ask gets what it finds.
    lookup.end.send(Some(501)).unwrap();
    own.ask(&CancellationToken::new()).await.unwrap();
    assert_eq!(own.gid(), Some(501));
    assert_eq!(
        (lookup.begun.try_recv(), lookup.begun.try_recv().is_err()),
        (Ok(false), true)
    );
}

/// The group belongs to the process, so the real call runs in a child: this test binary, re-executed.
#[cfg(target_os = "macos")]
pub(crate) mod child {
    #![allow(clippy::disallowed_methods)] // runs the test binary itself, and `id` at its absolute path

    use super::*;
    use crate::test_support::skuld_fixtures::TUN;
    use std::process::Command;

    const CHILD_ENV: &str = "HOLE_BRIDGE_OWN_GROUP_CHILD";
    const ANSWER: &str = "after-take=";

    /// Child-side entry; must run before skuld initializes.
    pub(crate) fn maybe_run() {
        let Ok(gid) = std::env::var(CHILD_ENV) else { return };
        let gid = gid.parse().expect("a group id");
        // SAFETY: takes no pointer and cannot fail.
        let is_root = unsafe { libc::geteuid() } == 0;

        // The group is there from the second try on, which a thread of the blocking pool makes.
        let group_made = AtomicBool::new(false);
        let own = OwnGroup::taken_by(move || {
            let group = group_made.swap(true, Ordering::SeqCst).then_some(gid);
            take_with(is_root, || Ok(group), os::set_group)
        });
        let runtime = tokio::runtime::Runtime::new().expect("a runtime");
        runtime
            .block_on(own.ask(&CancellationToken::new()))
            .expect("take the group");
        let taken = own.gid();

        let id = |flags: &[&str]| {
            let out = Command::new("/usr/bin/id").args(flags).output().expect("run id");
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        println!(
            "{ANSWER}{:?}, a child has uid {}, gid {}, real gid {}",
            taken,
            id(&["-u"]),
            id(&["-g"]),
            id(&["-g", "-r"])
        );
        std::process::exit(0);
    }

    /// What the kill switch's ruleset matches is the user and the group of the plugins, which the bridge starts.
    #[skuld::test(labels = [TUN])]
    fn a_child_of_a_bridge_that_took_the_group_runs_as_root_and_that_group() {
        let output = Command::new(std::env::current_exe().expect("current_exe"))
            .env(CHILD_ENV, "4286")
            .output()
            .expect("spawn the child");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let answer = stdout.lines().find_map(|line| line.strip_prefix(ANSWER));
        assert_eq!(
            answer,
            Some("Some(4286), a child has uid 0, gid 4286, real gid 4286"),
            "this test needs root. The child: {}\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
