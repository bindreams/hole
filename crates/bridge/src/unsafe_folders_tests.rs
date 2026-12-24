use super::*;
use std::io;

const OWNER: u32 = 501;
const SOMEONE: u32 = 502;

fn access(uid: u32, mode: u32, list_lets_others_change: bool) -> FolderAccess {
    FolderAccess {
        uid,
        mode,
        list_lets_others_change: Ok(list_lets_others_change),
    }
}

fn denied() -> FolderError {
    FolderError::from(io::Error::other("Permission denied"))
}

fn unsafe_folder(path: &str, causes: &[Cause]) -> UnsafeFolder {
    UnsafeFolder {
        path: PathBuf::from(path),
        causes: causes.to_vec(),
    }
}

fn for_the_service(folders: Vec<UnsafeFolder>) -> UnsafeFolders {
    UnsafeFolders {
        purpose: Purpose::Service,
        folders,
    }
}

#[skuld::test]
fn each_thing_that_lets_others_change_a_folder_is_a_cause_and_all_are_reported_together() {
    let by_someone = Cause::Owner { uid: SOMEONE };
    for (found, causes) in [
        (access(OWNER, 0o755, false), vec![]),
        (access(0, 0o755, false), vec![]),
        (access(OWNER, 0o1755, false), vec![]),
        (access(OWNER, 0o700, false), vec![]),
        (access(SOMEONE, 0o755, false), vec![by_someone.clone()]),
        (access(OWNER, 0o775, false), vec![Cause::Mode { mode: 0o775 }]),
        (access(OWNER, 0o757, false), vec![Cause::Mode { mode: 0o757 }]),
        (access(OWNER, 0o1777, false), vec![Cause::Mode { mode: 0o1777 }]),
        (access(OWNER, 0o755, true), vec![Cause::AccessList]),
        (
            access(SOMEONE, 0o777, true),
            vec![by_someone, Cause::Mode { mode: 0o777 }, Cause::AccessList],
        ),
    ] {
        assert_eq!(found.clone().causes(OWNER), causes, "{found:?}");
    }
}

#[skuld::test]
fn an_access_list_that_cannot_be_read_is_a_cause_beside_the_owner_and_the_mode() {
    let unreadable = Cause::Unreadable(denied());
    for (uid, mode, causes) in [
        (OWNER, 0o755, vec![unreadable.clone()]),
        (
            SOMEONE,
            0o777,
            vec![
                Cause::Owner { uid: SOMEONE },
                Cause::Mode { mode: 0o777 },
                unreadable.clone(),
            ],
        ),
    ] {
        let found = FolderAccess {
            list_lets_others_change: Err(denied()),
            ..access(uid, mode, false)
        };

        assert_eq!(found.clone().causes(OWNER), causes, "{found:?}");
    }
}

#[skuld::test]
fn what_is_below_is_hidden_by_a_folder_that_is_not_reached_and_not_by_who_may_change_one() {
    for (cause, hides) in [
        (Cause::Owner { uid: SOMEONE }, false),
        (Cause::Mode { mode: 0o777 }, false),
        (Cause::AccessList, false),
        (Cause::Link, true),
        (Cause::NotAFolder, true),
        (Cause::Unreadable(denied()), true),
        (Cause::NotMade(denied()), true),
    ] {
        assert_eq!(cause.hides_what_is_below(), hides, "{cause:?}");
    }
}

const LEAD: &str = "Hole does not put its service where someone other than root can change it, or in a folder it \
                    cannot check. Fix these, then try again.";

#[skuld::test]
fn each_cause_says_what_is_wrong_and_what_to_do_about_it() {
    for (cause, wrong, command) in [
        (
            Cause::Owner { uid: SOMEONE },
            "it is owned by uid 502",
            Some("sudo chown root:wheel '/Library/A B'"),
        ),
        (
            Cause::Mode { mode: 0o777 },
            "its mode is 777",
            Some("sudo chmod go-w '/Library/A B'"),
        ),
        (
            Cause::AccessList,
            "its access list lets others change it",
            Some("sudo chmod -N '/Library/A B'"),
        ),
        (
            Cause::Link,
            "it is a link; Hole does not install through a link. Replace it with a real folder.",
            None,
        ),
        (Cause::NotAFolder, "it is not a folder; move it away.", None),
        (
            Cause::Unreadable(denied()),
            "it could not be opened or checked: Permission denied; if this stays when you try again, choose Help → \
             Collect Logs... in the dashboard and report it on Hole's issue tracker. Read the logs before you post \
             them anywhere public, and attach the zip if you are comfortable with it.",
            None,
        ),
        (
            Cause::NotMade(denied()),
            "it is missing and could not be made: Permission denied; if this stays when you try again, choose Help → \
             Collect Logs... in the dashboard and report it on Hole's issue tracker. Read the logs before you post \
             them anywhere public, and attach the zip if you are comfortable with it.",
            None,
        ),
    ] {
        let commands = command.map_or(String::new(), |command| {
            format!("\n\nRun this in Terminal:\n\n{command}")
        });

        let instructions = for_the_service(vec![unsafe_folder("/Library/A B", &[cause])]).instructions();

        assert_eq!(instructions, format!("{LEAD}\n\n/Library/A B: {wrong}{commands}"));
    }
}

#[skuld::test]
fn the_instructions_name_every_folder_and_every_command() {
    let refusal = for_the_service(vec![
        unsafe_folder(
            "/Library/PrivilegedHelperTools",
            &[
                Cause::Owner { uid: SOMEONE },
                Cause::Mode { mode: 0o777 },
                Cause::AccessList,
            ],
        ),
        unsafe_folder("/Library/LaunchDaemons", &[Cause::Link]),
        unsafe_folder("/Library", &[Cause::Mode { mode: 0o775 }]),
    ]);

    assert_eq!(
        refusal.instructions(),
        format!(
            "{LEAD}\n\n\
             /Library/PrivilegedHelperTools: it is owned by uid 502, its mode is 777, \
             its access list lets others change it\n\
             /Library/LaunchDaemons: it is a link; Hole does not install through a link. Replace it with a real \
             folder.\n\
             /Library: its mode is 775\n\n\
             Run this in Terminal:\n\n\
             sudo chown root:wheel '/Library/PrivilegedHelperTools'\n\
             sudo chmod go-w '/Library/PrivilegedHelperTools'\n\
             sudo chmod -N '/Library/PrivilegedHelperTools'\n\
             sudo chmod go-w '/Library'"
        )
    );
}

#[skuld::test]
fn the_refusal_is_found_inside_an_io_error_and_nothing_else_is_taken_for_one() {
    let refusal = for_the_service(vec![unsafe_folder("/Library/LaunchDaemons", &[Cause::AccessList])]);
    let expected = refusal.instructions();

    let wrapped = std::io::Error::other(refusal);

    assert_eq!(UnsafeFolders::instructions_in(&wrapped), Some(expected));
    assert_eq!(
        UnsafeFolders::instructions_in(&std::io::Error::other("disk full")),
        None
    );
}

#[skuld::test]
fn a_refusal_says_what_the_folder_was_for() {
    for (purpose, error, lead) in [
        (
            Purpose::Service,
            "Hole cannot put its service in /var/db/hole (its mode is 777)",
            "Hole does not put its service where someone other than root can change it, or in a folder it cannot check.",
        ),
        (
            Purpose::UpdateFiles,
            "Hole cannot prepare an update in /var/db/hole (its mode is 777)",
            "Hole does not prepare an update where someone other than root can change it, or in a folder it cannot check.",
        ),
    ] {
        let refusal = UnsafeFolders {
            purpose,
            folders: vec![unsafe_folder("/var/db/hole", &[Cause::Mode { mode: 0o777 }])],
        };

        assert_eq!(refusal.to_string(), error);
        assert_eq!(
            refusal.instructions(),
            format!(
                "{lead} Fix these, then try again.\n\n/var/db/hole: its mode is 777\n\n\
                 Run this in Terminal:\n\nsudo chmod go-w '/var/db/hole'"
            )
        );
    }
}
