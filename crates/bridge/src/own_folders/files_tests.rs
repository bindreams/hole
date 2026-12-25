use super::*;

#[skuld::test]
fn a_state_folder_has_every_file_with_one_name_and_a_log_folder_one() {
    let mut expected = vec![
        ("bridge-routes.json", OwnFile::CrashRecord),
        ("bridge-dns.json", OwnFile::CrashRecord),
        ("bridge-dns.superseded.json", OwnFile::CrashRecord),
        ("bridge-plugins.json", OwnFile::CrashRecord),
        ("update-in-progress.json", OwnFile::CrashRecord),
        ("bridge-target.json", OwnFile::Setting),
        ("bridge-startup.json", OwnFile::Setting),
        ("bridge-lockdown.json", OwnFile::Setting),
        ("bridge-boottime.json", OwnFile::Setting),
    ];
    if cfg!(target_os = "macos") {
        expected.push(("bridge-failclosed.json", OwnFile::CrashRecord));
        expected.push(("bridge-lockdown-pf.json", OwnFile::CrashRecord));
    }
    assert_eq!(fixed(FolderKind::State).collect::<Vec<_>>(), expected);
    assert_eq!(
        fixed(FolderKind::Logs).collect::<Vec<_>>(),
        [("update-in-progress.json", OwnFile::CrashRecord)]
    );
}

#[skuld::test]
fn a_crash_marker_and_a_log_are_known_by_the_form_of_their_names() {
    let table = [
        ("crash-bridge-42.marker", Some(OwnFile::CrashRecord)),
        ("bridge.log", Some(OwnFile::Log)),
        ("gui.log.1", Some(OwnFile::Log)),
        ("gui-cli.log.1.fallback", Some(OwnFile::Log)),
        ("CRASH-bridge-42.Marker", Some(OwnFile::CrashRecord)),
        ("Bridge.LOG.1", Some(OwnFile::Log)),
        ("bridge-target.json", None),
        ("config.json", None),
        ("notes.log", None),
    ];
    for (name, expected) in table {
        assert_eq!(numbered(OsStr::new(name)), expected, "{name:?}");
    }
}

#[skuld::test]
fn a_record_set_aside_has_a_name_hole_does_not_know() {
    for record in ["bridge-routes.json", "crash-bridge-42.marker", "bridge.log"] {
        for n in [1, 2] {
            let aside = aside_name(OsStr::new(record), n);
            assert_eq!(numbered(&aside), None, "{aside:?}");
            assert!(fixed(FolderKind::State).all(|(name, _)| aside != *name), "{aside:?}");
        }
    }
}

#[skuld::test]
fn a_record_set_aside_keeps_as_much_of_its_name_as_fits() {
    let table = [
        ("a".to_owned(), 1, "a.set-aside".to_owned()),
        ("a".to_owned(), 12, "a.set-aside.12".to_owned()),
        ("x".repeat(245), 1, format!("{}.set-aside", "x".repeat(245))),
        ("x".repeat(255), 1, format!("{}.set-aside", "x".repeat(245))),
        ("x".repeat(255), 12, format!("{}.set-aside.12", "x".repeat(242))),
        // Two bytes each: a character is not cut in half.
        ("\u{e4}".repeat(127), 1, format!("{}.set-aside", "\u{e4}".repeat(122))),
    ];
    for (name, n, expected) in table {
        assert_eq!(aside_name(OsStr::new(&name), n), OsString::from(expected));
    }
}
