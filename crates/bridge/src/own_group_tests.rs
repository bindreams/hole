use super::*;

/// What [`take_with`] answers, and the group it set.
fn taken(is_root: bool, group: io::Result<Option<u32>>, set: io::Result<()>) -> (OwnGroup, Option<u32>) {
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
    assert!(matches!(own, OwnGroup::Taken(501)), "{own:?}");
    assert_eq!((own.gid(), set), (Some(501), Some(501)));
}

/// The ruleset must not name a group the process does not have: its permit would then let out others only.
#[skuld::test]
fn a_bridge_that_did_not_take_the_group_has_no_id() {
    let (own, set) = taken(false, Ok(Some(501)), Ok(()));
    assert!(matches!(own, OwnGroup::NotRoot), "{own:?}");
    assert_eq!((own.gid(), set), (None, None));

    let (own, set) = taken(true, Ok(None), Ok(()));
    assert!(matches!(own, OwnGroup::Missing), "{own:?}");
    assert_eq!((own.gid(), set), (None, None));

    let (own, set) = taken(true, Err(refused()), Ok(()));
    assert!(matches!(own, OwnGroup::Failed(_)), "{own:?}");
    assert_eq!((own.gid(), set), (None, None));

    let (own, set) = taken(true, Ok(Some(501)), Err(refused()));
    assert!(matches!(own, OwnGroup::Failed(_)), "{own:?}");
    assert_eq!((own.gid(), set), (None, Some(501)));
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

        let own = take_with(is_root, || Ok(Some(gid)), os::set_group);

        let id = |flags: &[&str]| {
            let out = Command::new("/usr/bin/id").args(flags).output().expect("run id");
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        println!(
            "{ANSWER}{:?}, a child has uid {}, gid {}, real gid {}",
            own.gid(),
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
