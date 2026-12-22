use super::*;

const OWNER: u32 = 501;
const SOMEONE: u32 = 502;

fn access(uid: u32, mode: u32, list_lets_others_change: bool) -> FolderAccess {
    FolderAccess {
        uid,
        mode,
        list_lets_others_change,
    }
}

const OWN: FolderKind = FolderKind::Own { at_link: false };
const LINKED: FolderKind = FolderKind::Own { at_link: true };

fn unsafe_folder(path: &str, kind: FolderKind, causes: &[Cause]) -> UnsafeFolder {
    UnsafeFolder {
        path: PathBuf::from(path),
        kind,
        causes: causes.to_vec(),
    }
}

/// The command that makes `change` to everything in `folder` but the links in it.
fn in_all_of(folder: &str, change: &str) -> String {
    format!("sudo find -H '{folder}' ! -type l -exec {change} {{}} +")
}

/// The lines of the instructions that are commands.
fn commands(folders: Vec<UnsafeFolder>) -> Vec<String> {
    UnsafeFolders(folders)
        .instructions()
        .lines()
        .filter(|line| line.starts_with("sudo "))
        .map(str::to_string)
        .collect()
}

#[skuld::test]
fn each_thing_that_lets_others_change_a_folder_is_a_cause_and_all_are_reported_together() {
    let by_someone = Cause::Owner { uid: SOMEONE };
    for (found, causes) in [
        (access(OWNER, 0o755, false), vec![]),
        (access(0, 0o755, false), vec![]),
        (access(OWNER, 0o1755, false), vec![]),
        (access(OWNER, 0o700, false), vec![]),
        (access(SOMEONE, 0o755, false), vec![by_someone]),
        (access(OWNER, 0o775, false), vec![Cause::Mode { mode: 0o775 }]),
        (access(OWNER, 0o757, false), vec![Cause::Mode { mode: 0o757 }]),
        (access(OWNER, 0o1777, false), vec![Cause::Mode { mode: 0o1777 }]),
        (access(OWNER, 0o755, true), vec![Cause::AccessList]),
        (
            access(SOMEONE, 0o777, true),
            vec![by_someone, Cause::Mode { mode: 0o777 }, Cause::AccessList],
        ),
    ] {
        assert_eq!(found.causes(OWNER), causes, "{found:?}");
    }
}

#[skuld::test]
fn each_cause_of_a_system_folder_has_the_command_that_removes_it_from_the_folder_alone() {
    for (cause, command) in [
        (Cause::Owner { uid: SOMEONE }, "sudo chown root:wheel '/Library/A B'"),
        (Cause::Mode { mode: 0o777 }, "sudo chmod go-w '/Library/A B'"),
        (Cause::AccessList, "sudo chmod -N '/Library/A B'"),
    ] {
        let folder = unsafe_folder("/Library/A B", FolderKind::System, &[cause]);
        assert_eq!(folder.remedies(None), [command], "{cause:?}");
    }
}

/// Whatever is wrong with one of Hole's own folders, the files in it may be another account's, so root takes them too.
#[skuld::test]
fn each_cause_of_holes_own_folder_has_the_commands_for_everything_in_it() {
    let own = |change| in_all_of("/var/A B", change);
    for (cause, expected) in [
        (Cause::Owner { uid: SOMEONE }, vec![own("chown root:wheel")]),
        (
            Cause::Mode { mode: 0o777 },
            vec![own("chown root:wheel"), own("chmod go-w")],
        ),
        (Cause::AccessList, vec![own("chown root:wheel"), own("chmod -N")]),
    ] {
        for kind in [OWN, LINKED] {
            let folder = unsafe_folder("/var/A B", kind, &[cause]);
            assert_eq!(folder.remedies(None), expected, "{cause:?} {kind:?}");
        }
    }
}

#[skuld::test]
fn the_instructions_print_no_command_twice_for_a_folder_inside_another() {
    let parent = unsafe_folder("/var/db/hole", OWN, &[Cause::Mode { mode: 0o777 }]);
    let child = unsafe_folder(
        "/var/db/hole/state",
        OWN,
        &[
            Cause::Owner { uid: SOMEONE },
            Cause::Mode { mode: 0o777 },
            Cause::AccessList,
        ],
    );

    assert_eq!(
        commands(vec![parent, child]),
        [
            in_all_of("/var/db/hole", "chown root:wheel"),
            in_all_of("/var/db/hole", "chmod go-w"),
            in_all_of("/var/db/hole/state", "chmod -N"),
        ]
    );
}

/// The command for the folder above stops at the link.
#[skuld::test]
fn the_instructions_keep_every_command_for_a_folder_reached_by_a_link() {
    let parent = unsafe_folder("/var/db/hole", OWN, &[Cause::Mode { mode: 0o777 }]);
    let child = unsafe_folder("/var/db/hole/state", LINKED, &[Cause::Mode { mode: 0o777 }]);

    assert_eq!(
        commands(vec![parent, child]),
        [
            in_all_of("/var/db/hole", "chown root:wheel"),
            in_all_of("/var/db/hole", "chmod go-w"),
            in_all_of("/var/db/hole/state", "chown root:wheel"),
            in_all_of("/var/db/hole/state", "chmod go-w"),
        ]
    );
}

#[skuld::test]
fn the_instructions_keep_the_commands_of_each_folder_side_by_side() {
    let log = unsafe_folder("/var/log/hole", OWN, &[Cause::AccessList]);
    let db = unsafe_folder("/var/db/hole", OWN, &[Cause::AccessList]);

    assert_eq!(
        commands(vec![log, db]),
        [
            in_all_of("/var/log/hole", "chown root:wheel"),
            in_all_of("/var/log/hole", "chmod -N"),
            in_all_of("/var/db/hole", "chown root:wheel"),
            in_all_of("/var/db/hole", "chmod -N"),
        ]
    );
}

#[skuld::test]
fn the_instructions_name_every_folder_and_every_command() {
    let refusal = UnsafeFolders(vec![
        unsafe_folder(
            "/Library/PrivilegedHelperTools",
            FolderKind::System,
            &[
                Cause::Owner { uid: SOMEONE },
                Cause::Mode { mode: 0o777 },
                Cause::AccessList,
            ],
        ),
        unsafe_folder(
            "/Library/LaunchDaemons",
            FolderKind::System,
            &[Cause::Mode { mode: 0o775 }],
        ),
    ]);

    assert_eq!(
        refusal.instructions(),
        "Hole does not put its service where someone other than root can change it, and someone can change \
         /Library/PrivilegedHelperTools and /Library/LaunchDaemons. Run this in Terminal, then try again:\n\n\
         sudo chown root:wheel '/Library/PrivilegedHelperTools'\n\
         sudo chmod go-w '/Library/PrivilegedHelperTools'\n\
         sudo chmod -N '/Library/PrivilegedHelperTools'\n\
         sudo chmod go-w '/Library/LaunchDaemons'"
    );
}

#[skuld::test]
fn the_refusal_is_found_inside_an_io_error_and_nothing_else_is_taken_for_one() {
    let refusal = UnsafeFolders(vec![unsafe_folder(
        "/Library/LaunchDaemons",
        FolderKind::System,
        &[Cause::AccessList],
    )]);
    let expected = refusal.instructions();

    let wrapped = std::io::Error::other(refusal);

    assert_eq!(UnsafeFolders::instructions_in(&wrapped), Some(expected));
    assert_eq!(
        UnsafeFolders::instructions_in(&std::io::Error::other("disk full")),
        None
    );
}
