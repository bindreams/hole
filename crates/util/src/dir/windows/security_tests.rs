use std::ffi::OsStr;
use std::os::windows::fs::symlink_file;
use std::path::Path;

use crate::account::current_user_sid;
use crate::dir::{Dir, Refusal};

/// What `icacls` prints for `path` when it is run with `args`: with none, the access list, one entry a line.
fn icacls(path: &Path, args: &[&str]) -> String {
    #[allow(
        clippy::disallowed_methods,
        reason = "a test's look at a list through Windows' own tool"
    )]
    let output = std::process::Command::new("icacls")
        .arg(path)
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "icacls {path:?}: {output:?}");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn listed(path: &Path) -> String {
    icacls(path, &[])
}

fn allow_everyone(path: &Path, rights: &str) {
    icacls(path, &["/grant", &format!("*S-1-1-0:{rights}")]);
}

/// How many entries the access list of `path` has.
fn entries(path: &Path) -> usize {
    listed(path).lines().filter(|line| line.contains(":(")).count()
}

/// This account alone, with full control.
fn mine_alone() -> String {
    let me = current_user_sid().unwrap();
    format!("D:P(A;OICI;FA;;;{me})")
}

#[skuld::test]
fn a_folders_list_is_replaced_and_what_is_in_it_keeps_its_own() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = tmp.path().join("folder");
    std::fs::create_dir(&folder).unwrap();
    allow_everyone(&folder, "(OI)(CI)F");
    let inside = folder.join("inside");
    std::fs::write(&inside, b"x").unwrap();
    let before = listed(&inside);

    Dir::open(&folder, false, None)
        .unwrap()
        .set_security(&mine_alone())
        .unwrap();

    assert_eq!(entries(&folder), 1, "{}", listed(&folder));
    assert!(
        !listed(&folder).contains("(I)"),
        "nothing is inherited: {}",
        listed(&folder)
    );
    assert_eq!(listed(&inside), before);
}

#[skuld::test]
fn a_folder_is_made_with_its_list_and_only_at_a_free_name() {
    let tmp = tempfile::tempdir().unwrap();
    allow_everyone(tmp.path(), "(OI)(CI)F");
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    dir.create_dir(OsStr::new("made"), &mine_alone()).unwrap();
    let again = dir.create_dir(OsStr::new("made"), &mine_alone()).err().unwrap();

    assert_eq!(
        entries(&tmp.path().join("made")),
        1,
        "{}",
        listed(&tmp.path().join("made"))
    );
    assert_eq!(again.kind(), std::io::ErrorKind::AlreadyExists);
}

#[skuld::test]
fn a_file_is_taken_by_name() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    allow_everyone(&file, "F");
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    dir.take_file(OsStr::new("file"), &mine_alone()).unwrap();

    assert_eq!(entries(&file), 1, "{}", listed(&file));
    assert_eq!(std::fs::read(&file).unwrap(), b"x");
}

#[skuld::test]
fn what_is_not_a_file_with_one_name_is_not_taken() {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    std::fs::write(&real, b"x").unwrap();
    std::fs::hard_link(&real, tmp.path().join("second")).unwrap();
    symlink_file(&real, tmp.path().join("link")).unwrap();
    std::fs::create_dir(tmp.path().join("folder")).unwrap();
    let before = listed(&real);
    let dir = Dir::open(tmp.path(), false, None).unwrap();

    for (name, refusal) in [
        ("second", Refusal::SecondName),
        ("link", Refusal::Symlink),
        ("folder", Refusal::NotRegular),
    ] {
        let err = dir.take_file(OsStr::new(name), &mine_alone()).unwrap_err();
        assert_eq!(Refusal::from_error(&err), Some(&refusal), "{name}: {err:?}");
    }

    assert_eq!(listed(&real), before);
}

/// The usual state of what a person makes at the root of a drive: it is theirs, and no entry of the list gives them the
/// right to set its owner.
#[skuld::test]
fn an_owner_whose_list_gives_it_no_full_control_can_still_be_named() {
    let tmp = tempfile::tempdir().unwrap();
    let me = current_user_sid().unwrap();
    let folder = tmp.path().join("folder");
    let mine = Dir::open(tmp.path(), false, None)
        .unwrap()
        .create_dir(OsStr::new("folder"), &mine_alone())
        .unwrap();
    std::fs::write(folder.join("file"), b"x").unwrap();
    for path in [folder.join("file"), folder.clone()] {
        // An elevated run made both the Administrators'.
        icacls(&path, &["/setowner", &format!("*{me}")]);
    }
    mine.take_file(OsStr::new("file"), "D:P(A;;0x1301bf;;;WD)").unwrap();
    mine.set_security("D:P(A;OICI;0x1301bf;;;WD)").unwrap();
    let security = format!("O:{me}{}", mine_alone());

    mine.take_file(OsStr::new("file"), &security).unwrap();
    mine.set_security(&security).unwrap();

    for path in [folder.join("file"), folder] {
        assert!(listed(&path).contains("(F)"), "{}", listed(&path));
    }
}

#[skuld::test]
fn a_folder_that_denies_its_owner_is_opened_to_be_taken() {
    let tmp = tempfile::tempdir().unwrap();
    let me = current_user_sid().unwrap();
    let folder = tmp.path().join("folder");
    std::fs::create_dir(&folder).unwrap();
    icacls(&folder, &["/setowner", &format!("*{me}")]);
    let dir = Dir::open_to_take(&folder).unwrap();
    assert!(dir.lets_this_process_add().unwrap());
    icacls(&folder, &["/deny", &format!("*{me}:(WD,AD)")]);

    let dir = Dir::open_to_take(&folder).unwrap();
    assert!(!dir.lets_this_process_add().unwrap());
    dir.set_security(&mine_alone()).unwrap();

    assert!(dir.lets_this_process_add().unwrap());
    dir.open_file(OsStr::new("file"), crate::dir::OpenFile::CreateNew { mode: 0o600 })
        .unwrap();
}
