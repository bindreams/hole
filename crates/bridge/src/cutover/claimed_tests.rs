use super::*;

use hole_common::update_marker::{self, MarkerInfo};

/// An update whose marker is claimed and whose folders hold what a copy and an unpacking left.
fn staged(state_dir: &std::path::Path, log_dir: &std::path::Path) -> ClaimedUpdate {
    let folders = StagingFolders::in_folder(state_dir);
    for folder in [folders.payload(), folders.images()] {
        std::fs::create_dir_all(folder.join("nested")).unwrap();
        std::fs::write(folder.join("nested").join("file"), b"staged").unwrap();
    }
    let driver = cosca::identity::ProcessId::current().to_record().unwrap();
    update_marker::claim(log_dir, &MarkerInfo { driver }, None).unwrap();
    ClaimedUpdate::new(log_dir.to_owned(), folders)
}

#[skuld::test]
async fn an_update_that_panics_leaves_nothing_staged_and_no_marker() {
    let (state_dir, log_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let update = staged(state_dir.path(), log_dir.path());
    let folders = update.folders().clone();

    let task = tokio::spawn(async move {
        let _update = update;
        panic!("a mock panic");
    });
    assert!(task.await.unwrap_err().is_panic());

    assert!(!folders.payload().exists());
    assert!(!folders.images().exists());
    assert!(!update_marker::is_present(log_dir.path()));
}

#[skuld::test]
fn an_update_that_launched_its_cutover_leaves_it_the_images_and_the_marker() {
    let (state_dir, log_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let update = staged(state_dir.path(), log_dir.path());
    let folders = update.folders().clone();

    update.launched();

    assert!(folders.images().join("nested").join("file").exists());
    assert!(update_marker::is_present(log_dir.path()));
}
