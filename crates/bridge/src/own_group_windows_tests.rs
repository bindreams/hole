//! What the kill switch is told of the ex-ray that galoshes unpacks.

use std::path::{Path, PathBuf};

use util::dir::Dir;

use super::*;
use crate::proxy::BridgeExe;

/// The installed service's source, with `runtime_dir` as its local app data.
fn installed(runtime_dir: &Path) -> PluginSource {
    PluginSource::InstallDir {
        exe: BridgeExe::Running,
        runtime_dir: Some(runtime_dir.to_path_buf()),
    }
}

/// The bridge and the plugins, and `unpacked`.
fn programs_and(unpacked: Option<PathBuf>) -> Option<OwnPrograms> {
    let bridge = std::env::current_exe().unwrap();
    let plugin_dir = bridge.parent().unwrap().canonicalize().unwrap();
    let plugins = ["ex-ray.exe", "galoshes.exe"].map(|name| plugin_dir.join(name));
    let files = [bridge].into_iter().chain(plugins).chain(unpacked);
    Some(OwnPrograms::of_files(files.collect()))
}

/// Gives every account full control of what is at `path`.
fn open_to_everyone(path: &Path) {
    Dir::open(path, false, None)
        .unwrap()
        .set_security("D:P(A;OICI;FA;;;WD)")
        .unwrap();
}

/// Before the first connect through galoshes, before the file is there, and after.
#[skuld::test]
fn the_kill_switch_is_told_of_the_unpacked_ex_ray_before_it_is_there() {
    let local_app_data = tempfile::tempdir().unwrap();
    let source = installed(local_app_data.path());
    let folder = local_app_data.path().join("galoshes");
    let named = programs_and(Some(folder.join("ex-ray")));

    assert_eq!(OwnGroup::unneeded().own_programs(&source), named);
    assert!(folder.is_dir(), "a missing program is known by its folder");
    assert_eq!(OwnGroup::unneeded().own_programs(&source), named);
    std::fs::write(folder.join("ex-ray"), b"unpacked").unwrap();
    assert_eq!(OwnGroup::unneeded().own_programs(&source), named);
}

/// Only the unpacked one is left out, and the connect goes on.
#[skuld::test]
fn an_unpacked_ex_ray_that_others_can_change_is_left_out() {
    let local_app_data = tempfile::tempdir().unwrap();
    let source = installed(local_app_data.path());
    let folder = local_app_data.path().join("galoshes");
    let ex_ray = folder.join("ex-ray");
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(&ex_ray, b"unpacked").unwrap();
    assert_eq!(
        OwnGroup::unneeded().own_programs(&source),
        programs_and(Some(ex_ray)),
        "HARNESS: nobody else can change it"
    );

    Dir::open(&folder, false, None)
        .unwrap()
        .take_file("ex-ray".as_ref(), "D:P(A;;FA;;;WD)")
        .unwrap();
    assert_eq!(
        OwnGroup::unneeded().own_programs(&source),
        programs_and(None),
        "the file"
    );

    std::fs::remove_file(folder.join("ex-ray")).unwrap();
    open_to_everyone(&folder);
    assert_eq!(
        OwnGroup::unneeded().own_programs(&source),
        programs_and(None),
        "the folder"
    );
}

/// Something in the way of the folder is no reason to fail a connect.
#[skuld::test]
fn an_unpacked_ex_ray_that_cannot_be_checked_is_left_out() {
    let local_app_data = tempfile::tempdir().unwrap();
    std::fs::write(local_app_data.path().join("galoshes"), b"in the way").unwrap();
    assert_eq!(
        OwnGroup::unneeded().own_programs(&installed(local_app_data.path())),
        programs_and(None)
    );
}
