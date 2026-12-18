use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use std::path::{Path, PathBuf};

use util::versioned_file::CannotRead;

use super::*;
use crate::routing::routing_tests::{a_split_no_install_here_plans, SCHEMA_4_RECORD, V4_HIGH, V4_LOW, V6_HIGH, V6_LOW};
use crate::routing::split::{HALVES, SUB_RANGES};

fn sample_ipv4() -> RouteState {
    let server_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
    RouteState {
        tun_name: "hole-tun".into(),
        server_ip,
        interface_name: "en0".into(),
        original_gateway: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
        route_form: RouteForm::Via,
        tun_descriptor: TunDescriptor::MaybeInherited,
        // The order v0.6.0 installed and recorded them in, which the golden files below hold.
        installed: vec![V4_LOW, V4_HIGH, V6_LOW, V6_HIGH, RouteId::ServerBypass],
        stale: Vec::new(),
    }
}

fn sample_ipv6() -> RouteState {
    let server_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    RouteState {
        tun_name: "hole-tun".into(),
        server_ip,
        interface_name: "Wi-Fi".into(),
        original_gateway: None,
        route_form: RouteForm::Via,
        tun_descriptor: TunDescriptor::MaybeInherited,
        installed: vec![V6_LOW],
        stale: Vec::new(),
    }
}

/// A record carrying a stale group from an earlier, still-unswept session —
/// the schema-3 shape [`a_schema_1_record_upgrades_to_the_halves_it_installed`] and
/// friends never exercise.
fn sample_ipv4_with_stale() -> RouteState {
    let stale_server_ip = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
    RouteState {
        stale: vec![StaleRecord {
            tun_name: "hole-tun".into(),
            server_ip: stale_server_ip,
            interface_name: "en1".into(),
            original_gateway: Some(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 1))),
            route_form: RouteForm::Via,
            tun_descriptor: TunDescriptor::MaybeInherited,
            installed: vec![RouteId::ServerBypass],
        }],
        ..sample_ipv4()
    }
}

fn save(dir: &Path, state: &RouteState, owner: Option<(u32, u32)>) -> Result<(), StoreError> {
    write(&file(dir), state, owner)
}

fn clear(dir: &Path) -> Result<Cleared, StoreError> {
    remove(&file(dir))
}

fn load_record(dir: &Path) -> Option<RouteState> {
    match read(&file(dir)) {
        Found::Records(record) => Some(record),
        Found::Nothing | Found::Unreadable { .. } => None,
    }
}

fn state_file(dir: &Path) -> PathBuf {
    dir.join(STATE_FILE_NAME)
}

fn write_raw(dir: &Path, bytes: &str) -> PathBuf {
    let path = state_file(dir);
    std::fs::write(&path, bytes).unwrap();
    path
}

#[skuld::test]
fn save_then_load_roundtrip_ipv4() {
    let dir = tempfile::tempdir().unwrap();
    let state = sample_ipv4();
    save(dir.path(), &state, None).unwrap();
    let loaded = load_record(dir.path()).unwrap();
    assert_eq!(loaded, state);
}

#[skuld::test]
fn save_then_load_roundtrip_ipv6() {
    let dir = tempfile::tempdir().unwrap();
    let state = sample_ipv6();
    save(dir.path(), &state, None).unwrap();
    let loaded = load_record(dir.path()).unwrap();
    assert_eq!(loaded, state);
}

#[skuld::test]
fn save_then_load_roundtrip_with_stale_groups() {
    let dir = tempfile::tempdir().unwrap();
    let state = sample_ipv4_with_stale();
    save(dir.path(), &state, None).unwrap();
    let loaded = load_record(dir.path()).unwrap();
    assert_eq!(loaded, state);
}

/// Either platform's record may name either table: a macOS record from 0.7.x names the halves.
#[skuld::test]
fn a_record_naming_every_split_any_release_installs_reads_back() {
    let dir = tempfile::tempdir().unwrap();
    let every_split: Vec<RouteId> = HALVES.into_iter().chain(SUB_RANGES).map(RouteId::Split).collect();
    let state = RouteState {
        installed: every_split.clone(),
        stale: vec![StaleRecord {
            installed: every_split,
            ..sample_ipv4_with_stale().stale.remove(0)
        }],
        ..sample_ipv4()
    };
    save(dir.path(), &state, None).unwrap();
    assert_eq!(load_record(dir.path()), Some(state));
}

#[skuld::test]
fn load_missing_is_absent() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(load(dir.path()), Loaded::Absent));
    assert!(matches!(read(&file(dir.path())), Found::Nothing));
    assert_eq!(blocking(dir.path()), None);
}

/// Every cause that makes a record unreadable, with what `read` must report.
fn unreadable_cases() -> Vec<(&'static str, String, CannotRead)> {
    vec![
        ("not json", "not valid json { .".into(), CannotRead::Corrupt),
        ("empty", String::new(), CannotRead::Corrupt),
        (
            "wrong shape",
            r#"{"version": 4, "server_ip": "203.0.113.1"}"#.into(),
            CannotRead::Corrupt,
        ),
        (
            "version zero",
            r#"{"version": 0, "tun_name": "t"}"#.into(),
            CannotRead::Corrupt,
        ),
        ("version a string", r#"{"version": "4"}"#.into(), CannotRead::Corrupt),
        ("version fractional", r#"{"version": 4.5}"#.into(), CannotRead::Corrupt),
        (
            "no version",
            r#"{"tun_name": "hole-tun", "server_ip": "203.0.113.1", "interface_name": "en0"}"#.into(),
            CannotRead::Corrupt,
        ),
        (
            "newer",
            r#"{"version": 7, "tun_name": "hole-tun", "server_ip": "203.0.113.1"}"#.into(),
            CannotRead::Newer,
        ),
        ("far newer", r#"{"version": 99}"#.into(), CannotRead::Newer),
        (
            "a split no release installs",
            r#"{"version": 6, "tun_name": "hole-tun", "server_ip": "203.0.113.1", "interface_name": "en0",
                "original_gateway": null, "route_form": "via", "tun_descriptor": "maybe-inherited",
                "installed": [{"split": "0.0.0.0/0"}], "stale": []}"#
                .into(),
            CannotRead::Corrupt,
        ),
    ]
}

#[skuld::test]
fn an_unreadable_record_is_reported_with_its_path_and_cause() {
    for (what, bytes, expected) in unreadable_cases() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_raw(dir.path(), &bytes);
        match read(&file(dir.path())) {
            Found::Unreadable { path: found, cause } => {
                assert_eq!(found, path, "{what}");
                assert_eq!(cause, WhyUnreadable::CannotRead(expected), "{what}");
            }
            other => panic!("{what}: expected an unreadable record, got {other:?}"),
        }
    }
}

#[skuld::test]
fn only_an_unreadable_record_blocks_a_connect() {
    for (what, bytes, _) in unreadable_cases() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_raw(dir.path(), &bytes);
        assert_eq!(blocking(dir.path()), Some(path), "{what}");
    }

    let dir = tempfile::tempdir().unwrap();
    assert_eq!(blocking(dir.path()), None, "no record");
    save(dir.path(), &sample_ipv4(), None).unwrap();
    assert_eq!(blocking(dir.path()), None, "a current record");
    write_raw(
        dir.path(),
        r#"{"version": 1, "tun_name": "t", "server_ip": "1.1.1.1", "interface_name": "e"}"#,
    );
    assert_eq!(blocking(dir.path()), None, "an older record migrates");
}

/// A file system whose reads are all denied; links and publishes are real.
struct DeniedRead;

impl util::versioned_file::Fs for DeniedRead {
    fn read(&self, _dir: &util::dir::ReadDir, _name: &std::ffi::OsStr) -> std::io::Result<Vec<u8>> {
        Err(std::io::ErrorKind::PermissionDenied.into())
    }
}

/// A record that is readable bytes on disk, whose read fails.
fn file_whose_reads_fail(dir: &Path) -> RouteFile {
    RouteFile::with_fs(dir, std::sync::Arc::new(DeniedRead))
}

/// A failed read is treated like a newer or corrupt record.
#[skuld::test]
fn a_read_that_fails_is_an_unreadable_record_with_its_kind() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_raw(dir.path(), r#"{"version": 4}"#);
    match read(&file_whose_reads_fail(dir.path())) {
        Found::Unreadable { path: found, cause } => {
            assert_eq!(found, path);
            assert_eq!(cause, WhyUnreadable::ReadFailed(std::io::ErrorKind::PermissionDenied));
        }
        other => panic!("expected an unreadable record, got {other:?}"),
    }
}

/// The path where the record should be is a directory, so the real read fails.
#[skuld::test]
fn a_record_whose_read_fails_blocks_a_connect() {
    let dir = tempfile::tempdir().unwrap();
    let path = state_file(dir.path());
    std::fs::create_dir(&path).unwrap();
    assert!(matches!(
        read(&file(dir.path())),
        Found::Unreadable {
            cause: WhyUnreadable::ReadFailed(_),
            ..
        }
    ));
    assert_eq!(blocking(dir.path()), Some(path));
}

#[skuld::test]
fn save_over_a_record_whose_read_fails_is_refused_and_leaves_it() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = r#"{"version": 4, "tun_name": "t"}"#;
    let path = write_raw(dir.path(), bytes);

    let err = write(&file_whose_reads_fail(dir.path()), &sample_ipv4(), None).expect_err("must refuse");

    assert!(
        matches!(&err, StoreError::ReadFailed { file, kind } if *file == STATE_FILE_NAME && *kind == std::io::ErrorKind::PermissionDenied),
        "{err:?}"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes);
    let leftovers: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
    assert_eq!(leftovers.len(), 1, "no temp file or backup may appear");
}

/// A second name for a record is read only when the folder's owner can vouch for the file; a test cannot make a file the
/// system owns, so the expectation follows the runner.
#[skuld::test]
fn a_route_record_with_a_second_name_reads_as_unreadable_when_the_runner_is_the_system() {
    use util::dir::testing::{planted_name_is_not_read, PlantedName, Reader};
    let scratch = tempfile::tempdir().unwrap();
    let reader = Reader {
        file: STATE_FILE_NAME,
        write_valid: &|dir| save(dir, &sample_ipv4(), None).unwrap(),
        reads_it: &|dir| load_record(dir).is_some(),
    };

    planted_name_is_not_read(scratch.path(), PlantedName::HardLink, &reader).unwrap();
}

#[skuld::test]
fn clear_over_a_record_whose_read_fails_keeps_it() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = r#"{"version": 4, "tun_name": "t"}"#;
    let path = write_raw(dir.path(), bytes);

    let cleared = remove(&file_whose_reads_fail(dir.path())).unwrap();

    assert_eq!(cleared, Cleared::Kept);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes);
}

#[skuld::test]
fn save_over_an_unreadable_record_is_refused_and_leaves_it() {
    for (what, bytes, cause) in unreadable_cases() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_raw(dir.path(), &bytes);

        let err = save(dir.path(), &sample_ipv4(), None).expect_err(what);

        assert!(
            matches!(err, StoreError::Unreadable { cause: c, .. } if c == cause),
            "{what}: {err:?}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes, "{what}");
        let leftovers: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "{what}: no temp file or backup may appear");
    }
}

#[skuld::test]
fn clear_over_an_unreadable_record_keeps_it() {
    for (what, bytes, _) in unreadable_cases() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_raw(dir.path(), &bytes);

        let cleared = clear(dir.path()).expect(what);

        assert_eq!(cleared, Cleared::Kept, "{what}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes, "{what}");
    }
}

#[skuld::test]
fn clear_missing_leaves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(clear(dir.path()).unwrap(), Cleared::Gone);
}

#[skuld::test]
fn clear_existing_removes_file() {
    let dir = tempfile::tempdir().unwrap();
    save(dir.path(), &sample_ipv4(), None).unwrap();
    assert!(dir.path().join(STATE_FILE_NAME).exists());
    assert_eq!(clear(dir.path()).unwrap(), Cleared::Gone);
    assert!(!dir.path().join(STATE_FILE_NAME).exists());
}

#[skuld::test]
fn save_creates_missing_dir() {
    let parent = tempfile::tempdir().unwrap();
    let nested = parent.path().join("a").join("b").join("c");
    save(&nested, &sample_ipv4(), None).unwrap();
    assert!(nested.join(STATE_FILE_NAME).exists());
}

// Golden files ========================================================================================================
//
// Bytes hand-written from `save`, so a change to the type cannot also move what
// it is checked against. v0.6.0 wrote schema 4 with this exact layout.

const V4_ON_DISK: &str = r#"{
  "version": 4,
  "tun_name": "hole-tun",
  "server_ip": "203.0.113.42",
  "interface_name": "en0",
  "original_gateway": "203.0.113.1",
  "route_form": "via",
  "installed": [
    "split-v4-low",
    "split-v4-high",
    "split-v6-low",
    "split-v6-high",
    "server-bypass"
  ],
  "stale": [
    {
      "tun_name": "hole-tun",
      "server_ip": "9.9.9.9",
      "interface_name": "en1",
      "original_gateway": "9.9.9.1",
      "route_form": "via",
      "installed": [
        "server-bypass"
      ]
    }
  ]
}"#;

const V5_ON_DISK: &str = r#"{
  "version": 5,
  "tun_name": "hole-tun",
  "server_ip": "203.0.113.42",
  "interface_name": "en0",
  "original_gateway": "203.0.113.1",
  "route_form": "via",
  "installed": [
    {
      "split": "0.0.0.0/1"
    },
    {
      "split": "128.0.0.0/1"
    },
    {
      "split": "::/1"
    },
    {
      "split": "8000::/1"
    },
    "server-bypass"
  ],
  "stale": [
    {
      "tun_name": "hole-tun",
      "server_ip": "9.9.9.9",
      "interface_name": "en1",
      "original_gateway": "9.9.9.1",
      "route_form": "via",
      "installed": [
        "server-bypass"
      ]
    }
  ]
}"#;

const V6_ON_DISK: &str = r#"{
  "version": 6,
  "tun_name": "hole-tun",
  "server_ip": "203.0.113.42",
  "interface_name": "en0",
  "original_gateway": "203.0.113.1",
  "route_form": "via",
  "tun_descriptor": "maybe-inherited",
  "installed": [
    {
      "split": "0.0.0.0/1"
    },
    {
      "split": "128.0.0.0/1"
    },
    {
      "split": "::/1"
    },
    {
      "split": "8000::/1"
    },
    "server-bypass"
  ],
  "stale": [
    {
      "tun_name": "hole-tun",
      "server_ip": "9.9.9.9",
      "interface_name": "en1",
      "original_gateway": "9.9.9.1",
      "route_form": "via",
      "tun_descriptor": "maybe-inherited",
      "installed": [
        "server-bypass"
      ]
    }
  ]
}"#;

#[skuld::test]
fn a_v4_file_written_by_v0_6_0_loads_migrated() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(state_file(dir.path()), V4_ON_DISK).unwrap();
    assert_eq!(load_record(dir.path()), Some(sample_ipv4_with_stale()));
}

#[skuld::test]
fn save_writes_schema_6() {
    let dir = tempfile::tempdir().unwrap();
    save(dir.path(), &sample_ipv4_with_stale(), None).unwrap();
    assert_eq!(std::fs::read_to_string(state_file(dir.path())).unwrap(), V6_ON_DISK);
}

/// A schema 5 record says nothing of its TUN descriptor, so a child may have held it: the record and every group read as
/// `MaybeInherited`, everything else as written.
#[skuld::test]
fn a_schema_5_record_migrates_to_maybe_inherited() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(state_file(dir.path()), V5_ON_DISK).unwrap();
    assert_eq!(load_record(dir.path()), Some(sample_ipv4_with_stale()));
}

#[skuld::test]
fn a_schema_4_record_migrates_to_maybe_inherited() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(state_file(dir.path()), SCHEMA_4_RECORD).unwrap();
    let loaded = load_record(dir.path()).expect("a v4 file must still drive recovery");
    assert_eq!(loaded.tun_descriptor, TunDescriptor::MaybeInherited);
    assert!(!loaded.stale.is_empty(), "the fixture carries a stale group");
    for g in &loaded.stale {
        assert_eq!(g.tun_descriptor, TunDescriptor::MaybeInherited, "{g:?}");
    }
}

// Unknown fields ======================================================================================================
//
// A record is the only evidence of what a run left in the routing table, so a
// field this release does not know must not make it unreadable: it is
// ignored, at every depth and in every version.

#[skuld::test]
fn route_record_with_an_unknown_field_still_loads() {
    let dir = tempfile::tempdir().unwrap();
    let mut json: serde_json::Value = serde_json::from_str(V6_ON_DISK).unwrap();
    json["from_the_future"] = serde_json::json!({"anything": [1, 2]});
    json["stale"][0]["also_from_the_future"] = serde_json::json!("x");
    std::fs::write(state_file(dir.path()), json.to_string()).unwrap();

    assert_eq!(
        load_record(dir.path()),
        Some(sample_ipv4_with_stale()),
        "an extra key at the top and inside a stale group must not discard the record"
    );
}

#[skuld::test]
fn older_route_records_ignore_unknown_fields_at_every_level() {
    let server_ip: IpAddr = "203.0.113.1".parse().unwrap();
    let expected = |installed: Vec<RouteId>, original_gateway: Option<IpAddr>, stale: Vec<StaleRecord>| RouteState {
        tun_name: "hole-tun".into(),
        server_ip,
        interface_name: "en0".into(),
        original_gateway,
        route_form: RouteForm::Via,
        tun_descriptor: TunDescriptor::MaybeInherited,
        installed,
        stale,
    };
    let stale_group = StaleRecord {
        tun_name: "hole-tun".into(),
        server_ip: "9.9.9.9".parse().unwrap(),
        interface_name: "en1".into(),
        original_gateway: Some("9.9.9.1".parse().unwrap()),
        route_form: RouteForm::Via,
        tun_descriptor: TunDescriptor::MaybeInherited,
        installed: vec![RouteId::ServerBypass],
    };
    let cases = [
        (
            serde_json::json!({
                "version": 1, "tun_name": "hole-tun", "server_ip": "203.0.113.1", "interface_name": "en0",
                "extra": true,
            }),
            expected(
                vec![RouteId::ServerBypass, V4_LOW, V4_HIGH, V6_LOW, V6_HIGH],
                None,
                Vec::new(),
            ),
        ),
        (
            serde_json::json!({
                "version": 2, "tun_name": "hole-tun", "server_ip": "203.0.113.1", "interface_name": "en0",
                "installed": ["split-v4-low"], "extra": true,
            }),
            expected(vec![V4_LOW], None, Vec::new()),
        ),
        (
            serde_json::json!({
                "version": 3, "tun_name": "hole-tun", "server_ip": "203.0.113.1", "interface_name": "en0",
                "original_gateway": "203.0.113.254", "installed": ["split-v4-low"], "extra": true,
                "stale": [{
                    "tun_name": "hole-tun", "server_ip": "9.9.9.9", "interface_name": "en1",
                    "original_gateway": "9.9.9.1", "installed": ["server-bypass"], "extra": true,
                }],
            }),
            expected(
                vec![V4_LOW],
                Some("203.0.113.254".parse().unwrap()),
                vec![stale_group.clone()],
            ),
        ),
        (
            serde_json::json!({
                "version": 4, "tun_name": "hole-tun", "server_ip": "203.0.113.1", "interface_name": "en0",
                "original_gateway": "203.0.113.254", "route_form": "via", "installed": ["split-v4-low"],
                "extra": true,
                "stale": [{
                    "tun_name": "hole-tun", "server_ip": "9.9.9.9", "interface_name": "en1",
                    "original_gateway": "9.9.9.1", "route_form": "via", "installed": ["server-bypass"],
                    "extra": true,
                }],
            }),
            expected(
                vec![V4_LOW],
                Some("203.0.113.254".parse().unwrap()),
                vec![stale_group.clone()],
            ),
        ),
        (
            serde_json::json!({
                "version": 5, "tun_name": "hole-tun", "server_ip": "203.0.113.1", "interface_name": "en0",
                "original_gateway": "203.0.113.254", "route_form": "via",
                "installed": [{"split": "0.0.0.0/1"}], "extra": true,
                "stale": [{
                    "tun_name": "hole-tun", "server_ip": "9.9.9.9", "interface_name": "en1",
                    "original_gateway": "9.9.9.1", "route_form": "via", "installed": ["server-bypass"],
                    "extra": true,
                }],
            }),
            expected(vec![V4_LOW], Some("203.0.113.254".parse().unwrap()), vec![stale_group]),
        ),
    ];
    for (json, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(state_file(dir.path()), json.to_string()).unwrap();
        assert_eq!(load_record(dir.path()), Some(expected), "{json}");
    }
}

// Schema migration ====================================================================================================
//
// A schema bump must not silently turn recovery into a no-op: the state file
// is the only record of what a crashed run leaked, so a rejected file leaves
// the host on split routes pointing at a TUN that no longer exists.

#[skuld::test]
fn a_schema_1_record_upgrades_to_the_halves_it_installed() {
    let dir = tempfile::tempdir().unwrap();
    let json = serde_json::json!({
        "version": 1,
        "tun_name": "hole-tun",
        "server_ip": "203.0.113.1",
        "interface_name": "en0",
    });
    std::fs::write(dir.path().join(STATE_FILE_NAME), json.to_string()).unwrap();

    let loaded = load_record(dir.path()).expect("a v1 file must still drive recovery, not be discarded");
    assert_eq!(loaded.tun_name, "hole-tun");
    assert_eq!(loaded.interface_name, "en0");
    assert_eq!(
        loaded.installed,
        vec![RouteId::ServerBypass, V4_LOW, V4_HIGH, V6_LOW, V6_HIGH],
        "v1 had no provenance and deleted every route it planned; the migration must delete the same set"
    );
    assert_eq!(loaded.original_gateway, None, "v1 never persisted a gateway");
    assert_eq!(loaded.stale, Vec::new(), "v1 had no stale-group concept");
}

#[skuld::test]
fn load_v2_migrates_preserving_installed_and_leaving_gateway_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let json = serde_json::json!({
        "version": 2,
        "tun_name": "hole-tun",
        "server_ip": "203.0.113.1",
        "interface_name": "en0",
        "installed": ["split-v4-low", "server-bypass"],
    });
    std::fs::write(dir.path().join(STATE_FILE_NAME), json.to_string()).unwrap();

    let loaded = load_record(dir.path()).expect("a v2 file must still drive recovery, not be discarded");
    assert_eq!(loaded.tun_name, "hole-tun");
    assert_eq!(loaded.interface_name, "en0");
    assert_eq!(
        loaded.installed,
        vec![V4_LOW, RouteId::ServerBypass],
        "v2 DID have provenance — unlike v1, the migration must preserve it exactly, not widen to the full planned set"
    );
    assert_eq!(
        loaded.original_gateway, None,
        "v2 never persisted a gateway — the migrated record falls back to an unscoped delete"
    );
    assert_eq!(loaded.stale, Vec::new(), "v2 had no stale-group concept");
}

/// A record without a `route_form` field predates on-link support entirely,
/// so every route it names was installed through a real gateway — teardown
/// must pick the gateway delete form, never default to (or panic on) the
/// interface-scoped form it never used.
#[skuld::test]
fn a_record_without_a_form_field_migrates_to_via() {
    let dir = tempfile::tempdir().unwrap();
    let json = serde_json::json!({
        "version": 3,
        "tun_name": "hole-tun",
        "server_ip": "203.0.113.1",
        "interface_name": "en0",
        "original_gateway": "203.0.113.254",
        "installed": ["server-bypass"],
        "stale": [],
    });
    std::fs::write(dir.path().join(STATE_FILE_NAME), json.to_string()).unwrap();

    let loaded = load_record(dir.path()).expect("a v3 file must still drive recovery, not be discarded");
    assert_eq!(
        loaded.route_form,
        RouteForm::Via,
        "a v3 record never had an on-link bypass"
    );
    assert_eq!(loaded.original_gateway, Some("203.0.113.254".parse().unwrap()));
}

/// The same migration, exercised on a carried-forward `stale` group nested
/// inside the v3 record — `StaleRecordV3` must migrate too, not just the
/// top-level fields.
#[skuld::test]
fn a_stale_group_without_a_form_field_migrates_to_via() {
    let dir = tempfile::tempdir().unwrap();
    let json = serde_json::json!({
        "version": 3,
        "tun_name": "hole-tun",
        "server_ip": "203.0.113.1",
        "interface_name": "en0",
        "original_gateway": null,
        "installed": [],
        "stale": [{
            "tun_name": "hole-tun",
            "server_ip": "9.9.9.9",
            "interface_name": "en1",
            "original_gateway": "9.9.9.1",
            "installed": ["server-bypass"],
        }],
    });
    std::fs::write(dir.path().join(STATE_FILE_NAME), json.to_string()).unwrap();

    let loaded = load_record(dir.path()).expect("a v3 file must still drive recovery, not be discarded");
    assert_eq!(loaded.stale.len(), 1);
    assert_eq!(loaded.stale[0].route_form, RouteForm::Via);
}

/// A 0.7.x record names the halves by their old names; each becomes the split of its own prefix, in the file's order.
#[skuld::test]
fn a_schema_4_record_upgrades_its_halves_to_their_prefixes() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(state_file(dir.path()), SCHEMA_4_RECORD).unwrap();

    assert_eq!(
        load_record(dir.path()),
        Some(RouteState {
            tun_name: "hole-tun".into(),
            server_ip: "203.0.113.1".parse().unwrap(),
            interface_name: "en0".into(),
            original_gateway: Some("203.0.113.254".parse().unwrap()),
            route_form: RouteForm::Via,
            tun_descriptor: TunDescriptor::MaybeInherited,
            installed: vec![RouteId::ServerBypass, V4_LOW, V4_HIGH, V6_LOW, V6_HIGH],
            stale: vec![StaleRecord {
                tun_name: "hole-tun-old".into(),
                server_ip: "9.9.9.9".parse().unwrap(),
                interface_name: "en1".into(),
                original_gateway: Some("9.9.9.1".parse().unwrap()),
                route_form: RouteForm::OnLink,
                tun_descriptor: TunDescriptor::MaybeInherited,
                installed: vec![V6_LOW],
            }],
        })
    );
}

#[skuld::test]
fn load_v1_loopback_migrates_without_the_bypass() {
    let dir = tempfile::tempdir().unwrap();
    let json = serde_json::json!({
        "version": 1,
        "tun_name": "hole-tun",
        "server_ip": "127.0.0.1",
        "interface_name": "en0",
    });
    std::fs::write(dir.path().join(STATE_FILE_NAME), json.to_string()).unwrap();

    let loaded = load_record(dir.path()).unwrap();
    assert!(
        !loaded.installed.contains(&RouteId::ServerBypass),
        "a loopback server never installs a bypass, got {:?}",
        loaded.installed
    );
}

// Canonical form ======================================================================================================
//
// `coalesce` is the shared primitive every group-consuming path (sweep,
// crash recovery) must route through: groups sharing an identity — the
// tuple that determines the teardown argv they'd each emit — merge into one,
// each survivor keeps only the ids that have a teardown, and an empty
// survivor is dropped.

fn group(server_ip: IpAddr, installed: Vec<RouteId>) -> StaleRecord {
    StaleRecord {
        tun_name: "hole-tun".into(),
        server_ip,
        interface_name: "en0".into(),
        original_gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
        route_form: RouteForm::Via,
        tun_descriptor: TunDescriptor::MaybeInherited,
        installed,
    }
}

#[skuld::test]
fn coalesce_merges_two_groups_with_identical_identity() {
    let server_ip = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
    let a = group(server_ip, vec![V4_LOW]);
    let b = group(server_ip, vec![V4_HIGH]);

    let merged = coalesce(vec![a, b]);

    assert_eq!(merged.len(), 1, "identical-identity groups must become one: {merged:?}");
    assert_eq!(merged[0].installed, vec![V4_LOW, V4_HIGH]);
}

#[skuld::test]
fn coalesce_merges_more_than_two_duplicate_entries() {
    // Simulates N consecutive failed install attempts to the same server,
    // each leaving its own unconfirmed leftover — they must fold into one
    // retried entry, not accumulate one per attempt.
    let server_ip = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
    let groups = vec![
        group(server_ip, vec![RouteId::ServerBypass]),
        group(server_ip, vec![RouteId::ServerBypass]),
        group(server_ip, vec![RouteId::ServerBypass]),
    ];

    let merged = coalesce(groups);

    assert_eq!(
        merged.len(),
        1,
        "repeated failed attempts must not each grow the stale list: {merged:?}"
    );
    assert_eq!(merged[0].installed, vec![RouteId::ServerBypass]);
}

#[skuld::test]
fn coalesce_keeps_distinct_identities_separate() {
    let a = group(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), vec![V4_LOW]);
    let b = group(IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)), vec![V4_LOW]);

    let merged = coalesce(vec![a.clone(), b.clone()]);

    assert_eq!(
        merged.len(),
        2,
        "different server_ip means different identity: {merged:?}"
    );
    assert!(merged.contains(&a));
    assert!(merged.contains(&b));
}

/// A loopback server gets no bypass, so no bypass delete exists for it: an id that can never drain must not pin the
/// group open forever.
#[skuld::test]
fn coalesce_drops_the_bypass_of_a_loopback_server() {
    let loopback = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let merged = coalesce(vec![group(loopback, vec![RouteId::ServerBypass])]);
    assert!(merged.is_empty(), "{merged:?}");
}

/// A split an older release installed is deleted by its own prefix, whether or not this release still plans it.
#[skuld::test]
fn coalesce_keeps_a_split_no_install_plans_now() {
    let g = group(
        IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
        vec![a_split_no_install_here_plans()],
    );
    assert_eq!(coalesce(vec![g.clone()]), vec![g]);
}

#[skuld::test]
fn coalesce_keeps_an_id_with_a_teardown_beside_one_without() {
    let loopback = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let mixed = group(loopback, vec![V4_LOW, RouteId::ServerBypass]);

    let merged = coalesce(vec![mixed]);

    assert_eq!(merged.len(), 1);
    assert_eq!(
        merged[0].installed,
        vec![V4_LOW],
        "the id with a teardown must survive even though its sibling was dropped"
    );
}

/// Recovery decides a group's splits by its `tun_descriptor`, so a migrated group must not merge into a fresh one of
/// the same identity.
#[skuld::test]
fn coalesce_keeps_groups_of_different_tun_descriptors_apart() {
    let server_ip = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
    let migrated = group(server_ip, vec![RouteId::ServerBypass]);
    let fresh = StaleRecord {
        tun_descriptor: TunDescriptor::CloseOnExec,
        ..migrated.clone()
    };

    let merged = coalesce(vec![migrated.clone(), fresh.clone()]);

    assert_eq!(merged, vec![migrated, fresh]);
}

/// A close-on-exec utun took its splits with it, so a group keeps only its bypass; a migrated group keeps its splits.
#[cfg(target_os = "macos")]
#[skuld::test]
fn coalesce_drops_a_close_on_exec_split() {
    let server_ip = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
    let close_on_exec = |installed| StaleRecord {
        tun_descriptor: TunDescriptor::CloseOnExec,
        ..group(server_ip, installed)
    };
    let mixed = vec![V4_LOW, a_split_no_install_here_plans(), RouteId::ServerBypass];

    let merged = coalesce(vec![close_on_exec(mixed.clone())]);
    assert_eq!(merged.len(), 1, "{merged:?}");
    assert_eq!(merged[0].installed, vec![RouteId::ServerBypass]);

    let split_only = coalesce(vec![close_on_exec(vec![V4_LOW, a_split_no_install_here_plans()])]);
    assert!(split_only.is_empty(), "{split_only:?}");

    let migrated = group(server_ip, mixed);
    assert_eq!(coalesce(vec![migrated.clone()]), vec![migrated]);
}

/// Pin `installed`'s and `tun_descriptor`'s wire form: a newer binary must read
/// them back from an older run's leftover file, so changing either's serialized
/// shape is a schema break needing a version bump and a migration arm.
#[skuld::test]
fn installed_routes_serialize_as_their_prefixes() {
    let dir = tempfile::tempdir().unwrap();
    let full_install = RouteState {
        installed: vec![RouteId::ServerBypass, V4_LOW, V4_HIGH, V6_LOW, V6_HIGH],
        stale: vec![StaleRecord {
            tun_descriptor: TunDescriptor::CloseOnExec,
            ..sample_ipv4_with_stale().stale.remove(0)
        }],
        ..sample_ipv4()
    };
    save(dir.path(), &full_install, None).unwrap();
    let raw = std::fs::read_to_string(dir.path().join(STATE_FILE_NAME)).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let expected: serde_json::Value = serde_json::from_str(
        r#"["server-bypass", {"split":"0.0.0.0/1"}, {"split":"128.0.0.0/1"}, {"split":"::/1"}, {"split":"8000::/1"}]"#,
    )
    .unwrap();
    assert_eq!(parsed["installed"], expected, "in:\n{raw}");
    assert_eq!(parsed["tun_descriptor"], "maybe-inherited", "in:\n{raw}");
    assert_eq!(parsed["stale"][0]["tun_descriptor"], "close-on-exec", "in:\n{raw}");
}

// Parse-failure reporting ---------------------------------------------------------------------------------------------
//
// `bridge-routes.json` records `server_ip` — a protected value — on the
// record itself and once per `StaleRecord`. `serde_json::Error`'s `Display`
// quotes the offending bytes back, and nothing arms redaction on the
// recovery path, so the classification in `load` is the only thing between a
// skewed file and `bridge.log`.

/// Capture this crate's records at `WARN` and above for the duration of `body`.
fn captured(body: impl FnOnce()) -> String {
    use tracing_subscriber::layer::{Layer, SubscriberExt};
    let writer = garter::test_utils::WaitableWriter::new();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
    );
    {
        let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
        body();
    }
    writer.snapshot()
}

/// The version is read first, so a file skewed badly enough to put an address
/// where the schema version belongs fails here.
#[skuld::test]
fn a_corrupt_route_state_never_echoes_its_contents_into_the_log() {
    const SECRET_ADDR: &str = "203.0.113.42";
    let json = format!(r#"{{"version":"{SECRET_ADDR}"}}"#);

    // Guard: without it this passes against a serde_json that stopped echoing.
    #[derive(Debug, Deserialize)]
    struct Probe {
        #[allow(dead_code)]
        version: u32,
    }
    let raw = serde_json::from_str::<Probe>(&json)
        .expect_err("must not parse")
        .to_string();
    assert!(raw.contains(SECRET_ADDR), "guard: serde_json echoes the value: {raw}");

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(state_file(dir.path()), &json).unwrap();

    let mut loaded = Some(sample_ipv4());
    let logs = captured(|| loaded = load_record(dir.path()));
    assert!(loaded.is_none(), "a corrupt record must not be acted on");
    assert!(!logs.contains(SECRET_ADDR), "the address reached bridge.log: {logs}");
    assert!(
        logs.contains("version is not a positive integer"),
        "the cause must survive so the warning stays actionable: {logs}"
    );
}

/// The second parse: the version is readable and current, so the record
/// itself is decoded — and a bad *variant tag* makes serde quote an
/// arbitrary caller-supplied string verbatim.
#[skuld::test]
fn a_corrupt_route_state_body_never_echoes_its_contents_into_the_log() {
    const SECRET_ADDR: &str = "203.0.113.42";
    let json = V6_ON_DISK.replacen(
        r#""route_form": "via""#,
        &format!(r#""route_form": "{SECRET_ADDR}""#),
        1,
    );
    assert!(json.contains(SECRET_ADDR), "the fixture must carry the address: {json}");

    let raw = serde_json::from_str::<RouteState>(&json)
        .expect_err("must not parse")
        .to_string();
    assert!(raw.contains(SECRET_ADDR), "guard: serde_json echoes the value: {raw}");

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(state_file(dir.path()), &json).unwrap();

    let mut loaded = Some(sample_ipv4());
    let logs = captured(|| loaded = load_record(dir.path()));
    assert!(loaded.is_none(), "a corrupt record must not be acted on");
    assert!(!logs.contains(SECRET_ADDR), "the address reached bridge.log: {logs}");
    assert!(
        logs.contains("line 7"),
        "position must survive so the warning stays actionable: {logs}"
    );
}
