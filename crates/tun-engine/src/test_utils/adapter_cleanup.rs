//! Removal of a test's own wintun adapter, for the privileged tests that create one and must not leave it behind
//! when they fail, and (Windows) the opening of a plain one.
//!
//! Production does not use it: it closes its adapter through wintun's own `Drop` when the engine's driver ends, and a
//! name glob here could match an adapter another process owns.
//!
//! Idempotent: no-op if the adapter is already gone. Requires admin privileges. On macOS the utun adapter is released
//! when its file descriptor closes, so this is a no-op there.

#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools

/// Build the PowerShell script [`remove_adapter`] executes. Extracted so the
/// escaping is unit-testable without spawning PowerShell or touching a real
/// adapter. `cfg`-gated to Windows-or-test rather than bare `windows`: its
/// one caller, [`remove_adapter`], is Windows-only, but the escaping is also
/// exercised directly by `adapter_cleanup_tests.rs` on every platform.
///
/// `tun_name` reaches a **single-quoted** PowerShell string, where a literal
/// `'` is the one character still given meaning (everything else, including
/// a space or a newline, is literal content): it must be doubled (`''`) to
/// escape it, or it would terminate the string early and let the remainder
/// be evaluated as PowerShell.
#[cfg(any(target_os = "windows", test))]
fn build_remove_adapter_script(tun_name: &str) -> String {
    let escaped = tun_name.replace('\'', "''");
    // `-ErrorAction SilentlyContinue` on Get-NetAdapter swallows the
    // "no MSFT_NetAdapter objects found" error so the pipe's overall
    // exit code is 0 when nothing matches (the test's device already
    // released its adapter).
    format!(
        "Get-NetAdapter -Name '{tun}*' -ErrorAction SilentlyContinue | \
         ForEach-Object {{ Remove-NetAdapter -Name $_.Name -Confirm:$false -ErrorAction SilentlyContinue }}",
        tun = escaped,
    )
}

/// Remove every adapter whose name starts with `tun_name`: the script globs
/// `'<tun_name>*'`, so a caller's name must share no prefix with an adapter
/// it does not own (the privileged tests use names outside `hole-tun`).
/// Failures are logged, never returned: the caller is already tearing down.
#[cfg(target_os = "windows")]
pub fn remove_adapter(tun_name: &str) {
    use std::os::windows::process::CommandExt;
    use tracing::{debug, warn};

    // The callers' names share no prefix, so the one checkable invariant is a
    // non-empty name: an empty one turns the glob below into `'*'` and deletes
    // every adapter on the machine.
    debug_assert!(
        !tun_name.is_empty(),
        "adapter_cleanup's provenance assumption drifted: an empty tun_name \
         would glob-match and delete every adapter on the machine"
    );

    let ps = build_remove_adapter_script(tun_name);

    // So a test run from a process with no console opens no window.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let result = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    match result {
        Ok(out) if out.status.success() => {
            debug!(tun = tun_name, "adapter cleanup done");
        }
        Ok(out) => {
            warn!(
                tun = tun_name,
                exit = ?out.status.code(),
                stderr = %String::from_utf8_lossy(&out.stderr),
                "Remove-NetAdapter returned non-zero — adapter may be leaked; \
                 run `scripts/network-reset.py` if connectivity is broken"
            );
        }
        Err(e) => {
            warn!(
                tun = tun_name,
                error = &e as &dyn std::error::Error,
                "failed to spawn Remove-NetAdapter; adapter may be leaked"
            );
        }
    }
}

/// A plain test adapter named `name`, holding `addr`/`netmask`. Unlike `Device::build` it requests no adapter GUID, so
/// a test can hold several at once, beside one `Device::build` opened with Hole's.
#[cfg(target_os = "windows")]
pub fn open_adapter(name: &str, addr: &str, netmask: &str) -> crate::device::PacketIo {
    let cidr = smoltcp::wire::Ipv4Cidr::from_netmask(
        addr.parse().expect("HARNESS: an IPv4 address"),
        netmask.parse().expect("HARNESS: an IPv4 netmask"),
    )
    .expect("HARNESS: a contiguous netmask");
    super::test_tun::off_async(|| crate::device::windows::open_plain(name, cidr, 1500))
        .unwrap_or_else(|e| panic!("HARNESS: cannot open the adapter {name}: {e:?}"))
}

/// The identity of an opened test adapter.
#[cfg(target_os = "windows")]
pub fn adapter_identity(adapter: &crate::device::PacketIo) -> crate::TunIdentity {
    use crate::device::identity::NameSource;
    crate::TunIdentity::synthetic(
        adapter.luid(),
        &adapter.tun_name().expect("HARNESS: the adapter's name"),
    )
}

/// Removes the adapter of `tun`, which [`crate::Device::build`] opened, while its handle is open, as Windows itself can
/// do. Returns once no interface has its LUID.
#[cfg(target_os = "windows")]
pub fn remove_hole_adapter(tun: &crate::TunIdentity) {
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let guid = windows::core::GUID::from_u128(crate::device::identity::HOLE_ADAPTER_GUID);
    let instance = format!(r"SWD\Wintun\{{{guid:?}}}");
    let removed = std::process::Command::new("pnputil")
        .args(["/remove-device", &instance])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .expect("HARNESS: run pnputil");
    // pnputil also asks for a restart when it has removed the adapter of an open handle.
    const ERROR_SUCCESS_REBOOT_REQUIRED: i32 = 3010;
    assert!(
        matches!(removed.status.code(), Some(0 | ERROR_SUCCESS_REBOOT_REQUIRED)),
        "HARNESS: pnputil did not remove {instance}: {}",
        String::from_utf8_lossy(&removed.stdout)
    );
    wait_until_removed(tun.luid());
}

/// Gives the adapter named `from` the name `to`, as a person does in Windows' settings.
#[cfg(all(test, target_os = "windows"))]
pub(crate) fn rename_adapter(from: &str, to: &str) {
    super::ps_output(&format!(
        "$ErrorActionPreference = 'Stop'; Rename-NetAdapter -Name '{from}' -NewName '{to}'"
    ));
    let renamed = crate::device::identity::alias_luid(to).expect("HARNESS: alias_luid");
    assert!(renamed.is_some(), "HARNESS: no adapter has the new name {to:?}");
}

/// Waits until no interface has `luid`: Windows removes a closed adapter after the call that closed it has returned.
#[cfg(target_os = "windows")]
pub(crate) fn wait_until_removed(luid: u64) {
    while let Some(index) = crate::device::identity::luid_index(luid).expect("HARNESS: luid_index") {
        println!("[wait_until_removed] interface {index} still has LUID {luid:#x}");
        // Paced re-check with no cap.
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

#[cfg(not(target_os = "windows"))]
pub fn remove_adapter(_tun_name: &str) {
    // macOS utun adapters are torn down by the kernel when their FD is
    // closed. The `tun::AsyncDevice` Drop on engine task exit handles
    // it. No defensive shell-out needed.
}

#[cfg(test)]
#[path = "adapter_cleanup_tests.rs"]
mod adapter_cleanup_tests;
