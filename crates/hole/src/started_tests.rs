use super::*;

/// The helper runs on, and the wait for its start is over.
#[skuld::test]
fn the_file_of_the_helper_ends_the_wait_for_it() {
    let started = StartedFile::new().unwrap();
    let (signs, sign) = mpsc::channel();
    let helper_runs_on = signs.clone();
    std::thread::scope(|threads| {
        let (over_tx, over) = mpsc::channel();
        let app = &started;
        threads.spawn(move || {
            app.wait(signs, &sign);
            over_tx.send(()).unwrap();
        });
        create(&started.path()).unwrap();
        // External event with a failure bound: the system announces the new file.
        let told = over.recv_timeout(std::time::Duration::from_secs(60));
        let _ = helper_runs_on.send(HelperSign::Ended);
        assert_eq!(told, Ok(()), "the system did not announce the file");
    });
}

/// The person declined, or the helper could not make the file.
#[skuld::test]
fn the_end_of_the_helper_ends_the_wait_for_its_start() {
    let started = StartedFile::new().unwrap();
    let (signs, sign) = mpsc::channel();
    signs.send(HelperSign::FolderChanged).unwrap();
    signs.send(HelperSign::Ended).unwrap();

    started.wait(signs.clone(), &sign);

    assert!(!started.path().exists(), "it was never there");
    let is_end = |sign| matches!(sign, HelperSign::Ended);
    assert!(!sign.try_iter().any(is_end), "the wait was over before the helper was");
}

#[skuld::test]
fn a_watch_that_fails_is_logged_and_the_file_is_looked_for() {
    let (signs, sign) = mpsc::channel();

    let log = garter::tracing_test::captured(|| on_folder_event(Err(notify::Error::generic("no more events")), &signs));

    assert!(log.contains("no more events"), "{log}");
    assert!(matches!(sign.try_recv(), Ok(HelperSign::FolderChanged)));
}

#[skuld::test]
fn nothing_is_left_of_the_file() {
    let started = StartedFile::new().unwrap();
    let path = started.path();
    create(&path).unwrap();
    assert!(path.exists());

    drop(started);

    assert!(!path.parent().unwrap().exists());
}

/// The folder is the person's to fill. A name planted there must not make the elevated helper create or change a file
/// anywhere else.
#[skuld::test]
fn a_planted_name_leads_the_helper_nowhere() {
    let elsewhere = tempfile::tempdir().unwrap();
    let (new, theirs) = (elsewhere.path().join("new"), elsewhere.path().join("theirs"));
    std::fs::write(&theirs, "theirs").unwrap();
    for target in [&new, &theirs] {
        let started = StartedFile::new().unwrap();
        util::dir::testing::plant_link(target, &started.path());

        assert!(create(&started.path()).is_err(), "{target:?}");
    }
    assert!(!new.exists());
    assert_eq!(std::fs::read(&theirs).unwrap(), b"theirs");
}

#[skuld::test]
fn a_file_that_is_there_is_left_as_it_is() {
    let started = StartedFile::new().unwrap();
    std::fs::write(started.path(), "theirs").unwrap();

    assert!(create(&started.path()).is_err());

    assert_eq!(std::fs::read(started.path()).unwrap(), b"theirs");
}
