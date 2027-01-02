use super::*;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// The place of a bridge that runs as the group with the id `gid`.
pub(crate) fn group_taken(gid: u32) -> OwnGroup {
    let gid = NonZeroU32::new(gid).unwrap();
    OwnGroup::taken_by(move || TakeOutcome::Taken(gid))
}

/// Hole's own programs as the kill switch must be told of them, for a bridge that runs as the group with the id `gid`.
#[cfg(target_os = "macos")]
pub(crate) fn programs_named(gid: Option<u32>, _plugin_dir: Option<&Path>) -> Option<OwnPrograms> {
    gid.map(|gid| OwnPrograms::of_group(gid.try_into().unwrap()))
}

/// Hole's own programs as the kill switch must be told of them, by their real files: the bridge, and the plugins in
/// `plugin_dir`, or beside the bridge.
#[cfg(target_os = "windows")]
pub(crate) fn programs_named(_gid: Option<u32>, plugin_dir: Option<&Path>) -> Option<OwnPrograms> {
    let bridge = std::env::current_exe().unwrap().canonicalize().unwrap();
    let plugin_dir = plugin_dir.unwrap_or(bridge.parent().unwrap()).canonicalize().unwrap();
    let plugins = ["ex-ray.exe", "galoshes.exe"].map(|name| plugin_dir.join(name));
    Some(OwnPrograms::of_files([bridge].into_iter().chain(plugins).collect()))
}

#[skuld::test]
fn the_kill_switch_is_told_of_the_bridge_and_of_every_plugin() {
    let beside_the_bridge = PluginSource::default();
    assert_eq!(
        group_taken(501).own_programs(&beside_the_bridge),
        programs_named(Some(501), None)
    );
    assert_eq!(
        OwnGroup::unneeded().own_programs(&beside_the_bridge),
        programs_named(None, None)
    );
}

#[cfg(target_os = "windows")]
#[path = "own_group_windows_tests.rs"]
mod windows_tests;

/// The place of a bridge that finds no group until the returned function has made one with the id `gid`.
pub(crate) fn group_made_later(gid: u32) -> (OwnGroup, impl Fn() + Send + Sync + 'static) {
    let gid = NonZeroU32::new(gid).unwrap();
    let made = Arc::new(AtomicBool::new(false));
    let own_group = OwnGroup::taken_by({
        let made = Arc::clone(&made);
        move || match made.load(Ordering::SeqCst) {
            true => TakeOutcome::Taken(gid),
            false => TakeOutcome::Missing,
        }
    });
    (own_group, move || made.store(true, Ordering::SeqCst))
}

/// The place of a bridge that finds no group. `looked` runs in each look.
pub(crate) fn group_never_made(looked: impl Fn() + Send + Sync + 'static) -> OwnGroup {
    OwnGroup::taken_by(move || {
        looked();
        TakeOutcome::Missing
    })
}

/// What [`take_with`] answers, and the group it set.
fn taken(is_root: bool, group: io::Result<Option<u32>>, set: io::Result<()>) -> (TakeOutcome, Option<u32>) {
    let mut asked = None;
    let own = take_with(
        is_root,
        || group,
        |gid| {
            asked = Some(gid.get());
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
    assert!(matches!(own, TakeOutcome::Taken(_)), "{own:?}");
    assert_eq!((own.gid().map(NonZeroU32::get), set), (Some(501), Some(501)));
}

/// The ruleset must not name a group the process does not have: its permit would then let out others only.
#[skuld::test]
fn a_bridge_that_did_not_take_the_group_has_no_id() {
    let (own, set) = taken(false, Ok(Some(501)), Ok(()));
    assert!(matches!(own, TakeOutcome::NotRoot), "{own:?}");
    assert_eq!((own.gid().map(NonZeroU32::get), set), (None, None));

    let (own, set) = taken(true, Ok(None), Ok(()));
    assert!(matches!(own, TakeOutcome::Missing), "{own:?}");
    assert_eq!((own.gid().map(NonZeroU32::get), set), (None, None));

    // The group of nearly every service of macOS.
    let (own, set) = taken(true, Ok(Some(0)), Ok(()));
    assert!(matches!(own, TakeOutcome::Failed(_)), "{own:?}");
    assert_eq!((own.gid().map(NonZeroU32::get), set), (None, None));

    let (own, set) = taken(true, Err(refused()), Ok(()));
    assert!(matches!(own, TakeOutcome::Failed(_)), "{own:?}");
    assert_eq!((own.gid().map(NonZeroU32::get), set), (None, None));

    let (own, set) = taken(true, Ok(Some(501)), Err(refused()));
    assert!(matches!(own, TakeOutcome::Failed(_)), "{own:?}");
    assert_eq!((own.gid().map(NonZeroU32::get), set), (None, Some(501)));
}

/// `hole bridge grant-access` can make the group while the bridge runs. A process that has the group sets it no more.
#[skuld::test]
fn a_group_made_after_the_start_is_taken_when_the_bridge_next_looks() {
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
    assert_eq!(own.gid(), None, "guard: there is no group yet");

    made.store(true, Ordering::SeqCst);
    assert_eq!(own.gid(), None, "asking for the id looks nothing up");

    own.look_again();
    own.look_again();
    assert_eq!(own.gid(), NonZeroU32::new(501));
    assert_eq!(sets.load(Ordering::SeqCst), 1);
}

/// Two tries at once could run the process as one group and keep the id of another.
#[skuld::test]
fn no_try_runs_beside_another() {
    let own = Arc::new(std::sync::OnceLock::<OwnGroup>::new());
    let alone = Arc::new(Mutex::new(Vec::new()));
    let group = OwnGroup::taken_by({
        let (own, alone) = (Arc::clone(&own), Arc::clone(&alone));
        move || {
            if let Some(own) = own.get() {
                alone.lock().unwrap().push(own.0.trying.try_lock().is_err());
            }
            TakeOutcome::Missing
        }
    });
    assert!(own.set(group.clone()).is_ok());
    group.look_again();
    group.look_again();
    assert_eq!(*alone.lock().unwrap(), [true, true]);
}

/// A later try can fail in another way than the one before, and `bridge.log` must not keep the old cause as the last.
#[skuld::test]
fn every_failed_try_is_logged_and_a_missing_group_once() {
    let outcomes = Mutex::new(vec![
        TakeOutcome::Missing,
        TakeOutcome::Failed(io::Error::other("setgid refused")),
        TakeOutcome::Failed(io::Error::other("no directory")),
        TakeOutcome::Missing,
        TakeOutcome::Missing,
    ]);
    let own = OwnGroup::taken_by(move || outcomes.lock().unwrap().pop().unwrap());

    let writer = crate::test_support::log_capture::VecWriter::new();
    let subscriber = tracing_subscriber::fmt().with_writer(writer.clone()).finish();
    let guard = garter::tracing_test::set_default_in_current_thread(subscriber);
    for _ in 0..4 {
        own.look_again();
    }
    drop(guard);

    let log = writer.snapshot_string();
    let said = |text: &str| log.matches(text).count();
    assert_eq!(
        (
            said("there is no `hole` group"),
            said("no directory"),
            said("setgid refused")
        ),
        (1, 1, 1),
        "{log}"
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

        // The group is there from the second try on, which another thread makes.
        let group_made = AtomicBool::new(false);
        let own = OwnGroup::taken_by(move || {
            let group = group_made.swap(true, Ordering::SeqCst).then_some(gid);
            take_with(is_root, || Ok(group), os::set_group)
        });
        let taken = std::thread::spawn(move || {
            own.look_again();
            own.gid()
        })
        .join()
        .expect("take the group");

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
