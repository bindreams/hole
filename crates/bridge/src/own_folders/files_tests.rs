use super::*;

/// That a state folder's list is complete is for `dir_writers_tests` to say.
#[skuld::test]
fn a_log_folder_has_one_file_with_one_name_and_a_state_folder_has_it_too() {
    let of_the_logs: Vec<_> = fixed(FolderKind::Logs).collect();

    assert_eq!(of_the_logs, [("update-in-progress.json", OwnFile::CrashRecord)]);
    assert!(fixed(FolderKind::State).any(|own| own == of_the_logs[0]));
}

#[skuld::test]
fn what_lives_in_a_state_folder_is_known_only_there() {
    // (name, in a state folder, in a log folder)
    let table = [
        ("bridge-dns.superseded.json", Some(OwnFile::CrashRecord), None),
        ("bridge-dns.superseded.2.json", Some(OwnFile::CrashRecord), None),
        ("bridge-dns.superseded.1.json", None, None),
        ("bridge-dns.superseded.old.json", None, None),
        ("bridge-settings.json.unreadable.bak", Some(OwnFile::Setting), None),
        ("bridge-settings.json.unreadable.7.bak", Some(OwnFile::Setting), None),
        ("bridge-routes.json.unreadable.bak", Some(OwnFile::Setting), None),
        (
            "update-in-progress.json.unreadable.bak",
            Some(OwnFile::Setting),
            Some(OwnFile::Setting),
        ),
        ("bridge-routes.134122-a.json", Some(OwnFile::CrashRecord), None),
        ("bridge-routes.a.b.json", None, None),
        // A volume can take these for the names above, and so for Hole's files.
        ("Bridge-DNS.superseded.json", Some(OwnFile::CrashRecord), None),
        ("bridge-dns.SUPERSEDED.2.json", Some(OwnFile::CrashRecord), None),
        ("Bridge-Routes.134122-A.JSON", Some(OwnFile::CrashRecord), None),
        ("BRIDGE-target.json.unreadable.bak", Some(OwnFile::Setting), None),
        // What a store that was cut short leaves: it holds what the file was to hold.
        (".bridge-target.json.4242.0.tmp", Some(OwnFile::Setting), None),
        (".Bridge-Routes.json.4242.0.tmp", Some(OwnFile::Setting), None),
        (".bridge-routes.134122-a.json.4242.0.tmp", Some(OwnFile::Setting), None),
        (".config.json.4242.0.tmp", None, None),
        ("bridge-settings.json.bak", None, None),
        ("config.json.unreadable.bak", None, None),
    ];
    for (name, in_state, in_logs) in table {
        let known = [FolderKind::State, FolderKind::Logs].map(|kind| numbered(kind, OsStr::new(name)));
        assert_eq!(known, [in_state, in_logs], "{name:?}");
    }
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
        for kind in [FolderKind::State, FolderKind::Logs] {
            assert_eq!(numbered(kind, OsStr::new(name)), expected, "{name:?} in {kind:?}");
        }
    }
}

#[skuld::test]
fn a_record_set_aside_has_a_name_hole_does_not_know() {
    for record in [
        "bridge-routes.json",
        "bridge-routes.1.json",
        "crash-bridge-42.marker",
        "bridge.log",
    ] {
        for n in [1, 2] {
            let aside = aside_name(OsStr::new(record), n);
            assert_eq!(numbered(FolderKind::State, &aside), None, "{aside:?}");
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
