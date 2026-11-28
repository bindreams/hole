use std::ffi::OsString;
use std::path::Path;

use windows::Win32::System::RestartManager::{
    RmConsole, RmCritical, RmExplorer, RmMainWindow, RmOtherWindow, RmService, RmUnknownApp, RM_APP_TYPE,
};

use super::{is_ended, ImageNames};

#[skuld::test]
fn a_process_is_the_images_by_the_last_component_of_its_image_path() {
    let names = ImageNames(vec![OsString::from("hole.exe"), OsString::from("HOLE~1.EXE")]);
    let table = [
        (r"C:\Program Files\hole\bin\hole.exe", true),
        (r"C:\PROGRA~1\hole\bin\HOLE.EXE", true),
        (r"C:\Program Files\Git\bin\..\..\hole\bin\hole.exe", true),
        (r"C:\PROGRA~1\hole\bin\HOLE~1.EXE", true),
        (r"C:\Windows\explorer.exe", false),
        (r"C:\Program Files\hole\bin\hole.exe.old-0.7.1", false),
        (r"C:\Program Files\hole\bin\xhole.exe", false),
        (r"C:\Program Files\hole\bin", false),
        (r"C:\", false),
    ];
    for (image, named) in table {
        assert_eq!(names.name_the_image(Path::new(image)), named, "{image}");
    }
}

#[skuld::test]
fn a_service_is_the_only_kind_left_running() {
    let table = [
        (RmService, false),
        (RmMainWindow, true),
        (RmOtherWindow, true),
        (RmConsole, true),
        (RmExplorer, true),
        (RmCritical, true),
        (RmUnknownApp, true),
        (RM_APP_TYPE(77), true),
    ];
    for (kind, ended) in table {
        assert_eq!(is_ended(kind), ended, "{kind:?}");
    }
}
