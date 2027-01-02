use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use std::path::{Path, PathBuf};

use util::versioned_file::CannotRead;

use super::*;
use crate::routing::routing_tests::{SCHEMA_4_RECORD, V4_HIGH, V4_LOW, V6_HIGH, V6_LOW};
use crate::routing::split::{HALVES, SUB_RANGES};

fn sample_ipv4() -> RouteState {
    let server_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
    RouteState {
        tun_name: "hole-tun".into(),
        server_ip,
        interface_name: "en0".into(),
        original_gateway: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
        route_form: RouteForm::Via,
        luids: None,
        // The order v0.6.0 installed and recorded them in, which the golden files below hold.
        installed: vec![V4_LOW, V4_HIGH, V6_LOW, V6_HIGH, RouteId::ServerBypass],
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
        luids: None,
        installed: vec![V6_LOW],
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

/// The record's path, iff a connect must be refused over it.
fn blocking(dir: &Path) -> Option<PathBuf> {
    match read(&file(dir)) {
        Found::Unreadable { path, cause } => {
            assert!(RouteState::ROLE.blocks_connect(cause), "{cause}");
            Some(path)
        }
        Found::Records(_) => None,
        Found::Nothing => None,
    }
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

/// The deletes of a session that a crash ended go by the LUIDs its record kept.
#[skuld::test]
fn a_record_keeps_its_sessions_luids() {
    let dir = tempfile::tempdir().unwrap();
    let state = RouteState {
        luids: Some(RouteLuids {
            tun: 0x35_0080_0000_0000,
            uplink: u64::MAX,
        }),
        ..sample_ipv4()
    };
    save(dir.path(), &state, None).unwrap();
    assert_eq!(load_record(dir.path()), Some(state));
}

/// Schema 5 as development builds before the LUIDs wrote it.
#[skuld::test]
fn a_schema_5_record_without_luids_reads_as_having_none() {
    let dir = tempfile::tempdir().unwrap();
    write_raw(
        dir.path(),
        r#"{"version": 5, "tun_name": "hole-tun", "server_ip": "203.0.113.42", "interface_name": "en0",
            "original_gateway": "203.0.113.1", "route_form": "via", "installed": [{"split": "0.0.0.0/1"}, "server-bypass"]}"#,
    );
    let expected = RouteState {
        installed: vec![V4_LOW, RouteId::ServerBypass],
        ..sample_ipv4()
    };
    assert_eq!(load_record(dir.path()), Some(expected));
}

/// Either platform's record may name either table: a macOS record from 0.7.x names the halves.
#[skuld::test]
fn a_record_naming_every_split_any_release_installs_reads_back() {
    let dir = tempfile::tempdir().unwrap();
    let state = RouteState {
        installed: HALVES.into_iter().chain(SUB_RANGES).map(RouteId::Split).collect(),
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
            r#"{"version": 6, "tun_name": "hole-tun", "server_ip": "203.0.113.1"}"#.into(),
            CannotRead::Newer,
        ),
        ("far newer", r#"{"version": 99}"#.into(), CannotRead::Newer),
        (
            "a split no release installs",
            r#"{"version": 5, "tun_name": "hole-tun", "server_ip": "203.0.113.1", "interface_name": "en0",
                "original_gateway": null, "route_form": "via", "installed": [{"split": "0.0.0.0/0"}]}"#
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

/// What [`V5_ON_DISK`] holds.
fn sample_schema_5() -> RouteState {
    RouteState {
        luids: Some(RouteLuids { tun: 7, uplink: 6 }),
        ..sample_ipv4()
    }
}

const V5_ON_DISK: &str = r#"{
  "version": 5,
  "tun_name": "hole-tun",
  "server_ip": "203.0.113.42",
  "interface_name": "en0",
  "original_gateway": "203.0.113.1",
  "route_form": "via",
  "luids": {
    "tun": 7,
    "uplink": 6
  },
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
  ]
}"#;

/// The routes of an earlier session, under `stale`, are not read.
#[skuld::test]
fn a_v4_file_written_by_v0_6_0_loads_migrated() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(state_file(dir.path()), V4_ON_DISK).unwrap();
    assert_eq!(load_record(dir.path()), Some(sample_ipv4()));
}

#[skuld::test]
fn save_writes_schema_5() {
    let dir = tempfile::tempdir().unwrap();
    save(dir.path(), &sample_schema_5(), None).unwrap();
    assert_eq!(std::fs::read_to_string(state_file(dir.path())).unwrap(), V5_ON_DISK);
}

// Unknown fields ======================================================================================================
//
// A record is the only evidence of what a run left in the routing table, so a
// field this release does not know must not make it unreadable: it is
// ignored, at every depth and in every version.

#[skuld::test]
fn route_record_with_an_unknown_field_still_loads() {
    let dir = tempfile::tempdir().unwrap();
    let mut json: serde_json::Value = serde_json::from_str(V5_ON_DISK).unwrap();
    json["from_the_future"] = serde_json::json!({"anything": [1, 2]});
    json["luids"]["also_from_the_future"] = serde_json::json!("x");
    std::fs::write(state_file(dir.path()), json.to_string()).unwrap();

    assert_eq!(
        load_record(dir.path()),
        Some(sample_schema_5()),
        "an extra key at the top and inside the LUIDs must not discard the record"
    );
}

#[skuld::test]
fn older_route_records_ignore_unknown_fields() {
    let server_ip: IpAddr = "203.0.113.1".parse().unwrap();
    let expected = |installed: Vec<RouteId>, original_gateway: Option<IpAddr>| RouteState {
        tun_name: "hole-tun".into(),
        server_ip,
        interface_name: "en0".into(),
        original_gateway,
        route_form: RouteForm::Via,
        luids: None,
        installed,
    };
    let cases = [
        (
            serde_json::json!({
                "version": 1, "tun_name": "hole-tun", "server_ip": "203.0.113.1", "interface_name": "en0",
                "extra": true,
            }),
            expected(vec![RouteId::ServerBypass, V4_LOW, V4_HIGH, V6_LOW, V6_HIGH], None),
        ),
        (
            serde_json::json!({
                "version": 2, "tun_name": "hole-tun", "server_ip": "203.0.113.1", "interface_name": "en0",
                "installed": ["split-v4-low"], "extra": true,
            }),
            expected(vec![V4_LOW], None),
        ),
        (
            serde_json::json!({
                "version": 3, "tun_name": "hole-tun", "server_ip": "203.0.113.1", "interface_name": "en0",
                "original_gateway": "203.0.113.254", "installed": ["split-v4-low"], "extra": true,
            }),
            expected(vec![V4_LOW], Some("203.0.113.254".parse().unwrap())),
        ),
        (
            serde_json::json!({
                "version": 4, "tun_name": "hole-tun", "server_ip": "203.0.113.1", "interface_name": "en0",
                "original_gateway": "203.0.113.254", "route_form": "via", "installed": ["split-v4-low"],
                "extra": true,
            }),
            expected(vec![V4_LOW], Some("203.0.113.254".parse().unwrap())),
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
            luids: None,
            installed: vec![RouteId::ServerBypass, V4_LOW, V4_HIGH, V6_LOW, V6_HIGH],
        })
    );
}

/// Releases before schema 5 added an IPv6 server's bypass by the interface, whatever form they recorded. On macOS it was
/// a host route, which the gateway form's delete finds.
#[skuld::test]
fn an_ipv6_bypass_of_an_older_release_is_deleted_as_it_was_added() {
    let dir = tempfile::tempdir().unwrap();
    let json = serde_json::json!({
        "version": 4,
        "tun_name": "hole-tun",
        "server_ip": "2001:db8::7",
        "interface_name": "en0",
        "original_gateway": "fe80::1",
        "route_form": "on-link",
        "installed": ["server-bypass"],
    });
    std::fs::write(state_file(dir.path()), json.to_string()).unwrap();

    let loaded = load_record(dir.path()).expect("a v4 file must still drive recovery");
    assert_eq!(loaded.route_form, RouteForm::Via);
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

/// Pin `installed`'s wire form: a newer binary must read it back from an older
/// run's leftover file, so changing a `RouteId`'s serialized shape is a schema
/// break needing a version bump and a migration arm.
#[skuld::test]
fn installed_routes_serialize_as_their_prefixes() {
    let dir = tempfile::tempdir().unwrap();
    let full_install = RouteState {
        installed: vec![RouteId::ServerBypass, V4_LOW, V4_HIGH, V6_LOW, V6_HIGH],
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
}

// Parse-failure reporting ---------------------------------------------------------------------------------------------
//
// `bridge-routes.json` records `server_ip`, a protected value. `serde_json::Error`'s `Display`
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
    let json = V5_ON_DISK.replacen(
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

/// What a rename to its name would lose. The folder's migration removes the second name that a cut-off store of Hole's own
/// leaves, before any sweep, so a record that has one then has it from someone else.
#[skuld::test]
fn a_record_may_yet_tell_of_routes_unless_no_read_of_it_can() {
    use util::versioned_file::UnreadableKind;

    let failed = |kind| Loaded::Unreadable {
        error: std::sync::Arc::new(io::ErrorKind::PermissionDenied.into()),
        kind,
    };
    let value = sample_ipv4();
    // What the bytes decide cannot be built here, so it is read. No bytes are `Obsolete` to this chain.
    let read = |bytes: &str| {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(state_file(dir.path()), bytes).unwrap();
        file(dir.path()).observe().loaded
    };
    let corrupt = read("{");
    let newer = read(r#"{"version": 6}"#);
    assert!(matches!(corrupt, Loaded::Corrupt { .. }), "{corrupt:?}");
    assert!(matches!(newer, Loaded::Newer { .. }), "{newer:?}");
    let table = [
        (Loaded::Current { value, found: 5 }, true),
        (Loaded::Absent, false),
        (failed(UnreadableKind::File), true),
        (failed(UnreadableKind::Unprobed), true),
        (failed(UnreadableKind::Directory), true),
        (failed(UnreadableKind::SecondName), false),
        (failed(UnreadableKind::NotAFile), false),
        (failed(UnreadableKind::ForeignFile), false),
        (corrupt, false),
        (newer, false),
    ];
    for (record, tells) in table {
        assert_eq!(may_yet_tell(&record), tells, "{record:?}");
    }
}

/// The troubleshooting page has a person run `scripts/network-reset.py` when a bypass stayed: it has to find each record
/// that tells of one, whatever lies beside it.
#[skuld::test]
fn network_reset_finds_every_record_that_hole_writes() {
    let dir = tempfile::tempdir().unwrap();
    let boot = |id| BootId::new(id).unwrap();
    for (file, server) in [
        (own_file(dir.path(), Some(&boot("134122-this"))), "203.0.113.42"),
        (own_file(dir.path(), Some(&boot("D5C7A9E0-0000"))), "2001:db8::1"),
        (file(dir.path()), "203.0.113.43"),
    ] {
        let record = RouteState {
            server_ip: server.parse().unwrap(),
            ..sample_ipv4()
        };
        write(&file, &record, None).unwrap();
    }
    let damaged = own_file(dir.path(), Some(&boot("1-damaged")));
    std::fs::write(damaged.path(), "{").unwrap();
    std::fs::write(dir.path().join("bridge-dns.json"), "{}").unwrap();

    let found = crate::routing::split::split_tests::ask_network_reset(
        "(lambda found: [sorted(r['server_ip'] for r in found[0]), [p.name for p in found[1]]])\
         (script['load_route_records']([Path(asked)]))",
        &serde_json::json!(dir.path()),
    );

    let servers = ["2001:db8::1", "203.0.113.42", "203.0.113.43"];
    assert_eq!(found, serde_json::json!([servers, ["bridge-routes.1-damaged.json"]]));
}
