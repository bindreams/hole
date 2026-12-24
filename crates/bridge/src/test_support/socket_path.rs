//! Paths for the sockets that tests bind.

use std::path::{Path, PathBuf};
use std::sync::Arc;

/// A socket's path, in a folder that is removed with the last clone of this.
#[derive(Clone)]
pub(crate) struct TestSocketPath {
    path: PathBuf,
    _folder: Arc<tempfile::TempDir>,
}

pub(crate) fn test_socket_path(name: &str) -> TestSocketPath {
    let folder = tempfile::tempdir().unwrap();
    TestSocketPath {
        path: folder.path().join(format!("{name}.sock")),
        _folder: Arc::new(folder),
    }
}

impl std::ops::Deref for TestSocketPath {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for TestSocketPath {
    fn as_ref(&self) -> &Path {
        self
    }
}
