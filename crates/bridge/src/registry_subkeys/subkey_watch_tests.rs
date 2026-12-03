//! The elevated test loads a hive under `HKEY_USERS` as a sign-in does, which only an administrator may. An unelevated
//! run without `SKULD_LABELS='!tun'` fails it.

use util::system_tool::SystemTool;
use windows::Win32::System::Registry::{RegConnectRegistryW, HKEY_USERS};
use windows_registry::USERS;

use super::*;
use crate::test_support::registry_scratch::ScratchKey;
use crate::test_support::skuld_fixtures::TUN;

const AREA: &str = "subkey-watch";

#[skuld::test]
fn a_key_left_alone_has_not_changed() {
    let (_scratch, key) = ScratchKey::created(AREA, "alone");
    key.create("child").expect("create");

    let watch = SubkeyWatch::arm(&key).expect("arm");

    assert!(!watch.changed().expect("read"), "nothing changed since the arm");
}

#[skuld::test]
fn a_lost_and_a_gained_subkey_each_change_the_key() {
    let (_scratch, key) = ScratchKey::created(AREA, "children");
    key.create("child").expect("create");

    let watch = SubkeyWatch::arm(&key).expect("arm");
    key.remove_tree("child").expect("delete");
    assert!(watch.changed().expect("read"), "a subkey was deleted");

    let watch = SubkeyWatch::arm(&key).expect("arm again");
    assert!(!watch.changed().expect("read"), "nothing changed since the second arm");
    key.create("child").expect("create");
    assert!(watch.changed().expect("read"), "a subkey was created");
}

/// What a pass over `HKEY_USERS` rests on: a hive that is loaded or unloaded changes it.
#[skuld::test(labels = [TUN], serial = TUN)]
fn a_hive_loaded_and_a_hive_unloaded_each_change_hkey_users() {
    let (scratch, key) = ScratchKey::created(AREA, "hive");
    key.create("child").expect("create");
    let folder = tempfile::tempdir().expect("a folder for the hive file");
    let file = folder.path().join("hive");
    let file = file.to_str().expect("a UTF-8 path");
    reg(&["save", &format!(r"HKCU\{}", scratch.path()), file]);
    let name = format!("hole-tests-{}", std::process::id());
    let hive = format!(r"HKU\{name}");

    let users = users_by_own_handle();
    let watch = clear_watch(&users);
    reg(&["load", &hive, file]);
    let _unload = Unload(&hive);
    assert!(USERS.open(&name).is_ok(), "the hive is loaded");
    assert!(watch.changed().expect("read"), "a hive was loaded");

    let users = users_by_own_handle();
    let watch = clear_watch(&users);
    reg(&["unload", &hive]);
    assert!(USERS.open(&name).is_err(), "the hive is unloaded");
    assert!(watch.changed().expect("read"), "a hive was unloaded");
}

/// `HKEY_USERS` by a handle nothing has watched: on one that was, Windows reports a change from before the watch, and
/// opening `USERS` gives back the one predefined handle. Closing it signals its watches.
fn users_by_own_handle() -> Key {
    let mut key = HKEY::default();
    // SAFETY: `key` outlives the call, which writes to nothing else.
    let status = unsafe { RegConnectRegistryW(None, HKEY_USERS, &mut key) };
    assert!(status.is_ok(), "open HKEY_USERS: {status:?}");
    // SAFETY: the handle was opened above and nothing else owns it.
    unsafe { Key::from_raw(key.0) }
}

/// A watch that has seen no change yet. Another account's hive may load right after a watch is armed.
fn clear_watch(users: &Key) -> SubkeyWatch {
    loop {
        let watch = SubkeyWatch::arm(users).expect("arm");
        if !watch.changed().expect("read") {
            return watch;
        }
    }
}

/// Unloads the hive of a test that failed before it did.
struct Unload<'a>(&'a str);

impl Drop for Unload<'_> {
    fn drop(&mut self) {
        let _ = reg_command(&["unload", self.0]).output();
    }
}

fn reg(args: &[&str]) {
    let out = reg_command(args).output().expect("run reg.exe");
    assert!(
        out.status.success(),
        "reg {args:?} (needs an elevated shell): {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn reg_command(args: &[&str]) -> std::process::Command {
    let mut command = SystemTool::Reg.command().expect("the system directory");
    command.args(args);
    command
}
