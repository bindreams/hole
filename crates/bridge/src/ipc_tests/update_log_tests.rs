//! What bridge.log has of an update request that launched no cutover.

use super::*;

const ENDED: &str = "the update ended without a cutover";

/// A request that passes every check up to the payload's hash, and the bridge it is sent to. All their folders are in
/// `folder`.
struct Sent {
    state: IpcState<MockProxy, MockRouting>,
    request: UpdateApplyRequest,
    folder: tempfile::TempDir,
}

impl Sent {
    fn new() -> Sent {
        let folder = tempfile::tempdir().unwrap();
        let [logs, state_dir] = ["logs", "state"].map(|name| folder.path().join(name));
        std::fs::create_dir(&logs).unwrap();
        std::fs::create_dir(&state_dir).unwrap();
        let payload = folder.path().join("payload");
        std::fs::write(&payload, b"hello world").unwrap();
        let request = UpdateApplyRequest {
            sha256sums: RELEASED_SHA256SUMS.into(),
            sha256sums_minisig: RELEASED_SHA256SUMS_MINISIG.into(),
            ..update_request(&payload, folder.path())
        };
        let state = IpcState::new(mock_proxy_in(state_dir), OWN_VERSION, logs, PathBuf::new(), lifecycle());
        Sent {
            state: as_the_service(state),
            request,
            folder,
        }
    }

    /// Sends `body`. Returns the answer's status and the log at `level`, which names none of the folders.
    fn log_at(self, level: tracing::Level, body: Vec<u8>) -> (StatusCode, String) {
        let request = http::Request::post(ROUTE_UPDATE_APPLY)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body))
            .unwrap();
        // The handler's own task is on this thread, whose log is captured.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut status = None;
        let log = garter::tracing_test::captured_at(level, || {
            let router = build_router(Arc::new(self.state), OWN_VERSION);
            let answer = runtime.block_on(router.oneshot(request)).unwrap();
            status = Some(answer.status());
        });
        let folder = self.folder.path().file_name().unwrap().to_str().unwrap();
        assert!(!log.contains(folder), "a path is in the log: {log}");
        (status.unwrap(), log)
    }
}

/// The line is at the log's default level, and there is one.
#[skuld::test(labels = [UPDATE_PAYLOAD], serial = UPDATE_PAYLOAD)]
fn an_update_that_launches_no_cutover_leaves_one_line_that_says_why() {
    type Spoil = fn(&mut Sent);
    let table: &[(&str, Spoil, u16, &str)] = &[
        (
            "the log folder",
            |sent| {
                let found = FoldersAtStart {
                    repair: FolderRepair::LogFolderUnusable,
                    logs_unusable: true,
                };
                sent.state.folders_at_start.set(found).unwrap();
            },
            500,
            "log folder",
        ),
        (
            "a second update",
            |sent| {
                let driver = cosca::identity::ProcessId::current().to_record().unwrap();
                let marker = build_cutover_marker(driver);
                hole_common::update_marker::claim(&sent.state.log_dir, &marker, None).unwrap();
            },
            409,
            "a cutover is already in progress",
        ),
        (
            "the bridge's version",
            |sent| sent.state.installed = None,
            500,
            "its own version",
        ),
        (
            "the archive",
            |sent| sent.request.asset_name = archive_name("0.7.1"),
            412,
            "is not newer",
        ),
        ("no consent", |sent| sent.request.consent = false, 403, "consent"),
        (
            "an Exit",
            |sent| {
                let _ = sent.state.lifecycle.begin_exit(|| false).unwrap();
            },
            409,
            "Hole is exiting",
        ),
        (
            "the marker",
            |sent| {
                std::fs::remove_dir(&sent.state.log_dir).unwrap();
                std::fs::write(&sent.state.log_dir, "a file").unwrap();
            },
            500,
            "marker",
        ),
        (
            "the payload",
            |sent| sent.request.payload_path.push_str("-missing"),
            500,
            "payload is not a readable file",
        ),
        ("the payload's hash", |_| {}, 422, "SHA-256 hash mismatch"),
        #[cfg(target_os = "macos")]
        (
            "no destination",
            |sent| sent.request.app_dest = None,
            400,
            "names no destination",
        ),
        #[cfg(target_os = "macos")]
        (
            "another bundle",
            |sent| sent.request.app_dest = Some(sent.folder.path().join("Missing.app").to_string_lossy().into()),
            400,
            "not a readable Hole bundle",
        ),
        #[cfg(target_os = "macos")]
        (
            "a bridge started by hand",
            |sent| sent.state.service_folder = None,
            500,
            "nowhere to stage",
        ),
    ];
    let mut wrong = Vec::new();
    for (what, spoil, status, why) in table {
        let mut sent = Sent::new();
        spoil(&mut sent);
        let body = serde_json::to_vec(&sent.request).unwrap();

        let (answered, log) = sent.log_at(tracing::Level::INFO, body);

        let lines: Vec<&str> = log.lines().filter(|line| line.contains(ENDED)).collect();
        if answered != *status || lines.len() != 1 || !lines[0].contains(why) {
            wrong.push(format!("{what}: {answered}\n{log}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The reason quotes the request, so it is a debug line alone.
#[skuld::test]
fn an_update_request_that_cannot_be_read_leaves_one_line_without_what_it_holds() {
    let body = || br#"{"payload_path":"x","consent":"quoted"}"#.to_vec();

    let (status, log) = Sent::new().log_at(tracing::Level::INFO, body());
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(log.matches(ENDED).count(), 1, "{log}");
    assert!(!log.contains("quoted"), "{log}");

    let (_, log) = Sent::new().log_at(tracing::Level::DEBUG, body());
    assert!(log.contains("quoted"), "{log}");
}
